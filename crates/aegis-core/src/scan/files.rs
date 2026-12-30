//! 檔案系統掃描：YARA、已知雜湊、路徑 IOC，以及 detection-heuristics.md 的 F／S 類目錄規則。

use crate::env::{ScanEnv, is_within, is_within_or_eq, norm, strip_prefix_ci};
use crate::cache::{FileKey, ScanCache, path_id};
use crate::feeds::DriverFeed;
use crate::scan::drivers::{MAX_DRIVER_SIZE, match_driver};
use crate::scan::renpy;
use std::sync::Arc;
use crate::finding::{Finding, Severity, Target};
use crate::progress::{ScanProgress, Stage};
use crate::rules::{RuleSet, yara_severity};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};
use walkdir::{DirEntry, WalkDir};

const MB: u64 = 1024 * 1024;

/// 會跑 YARA 的副檔名（triage-playbook 步驟 6 的清單，加上設定檔與專案檔）。
const SCRIPT_OR_BINARY_EXT: &[&str] = &[
    "exe", "dll", "sys", "scr", "com", "cpl", "ocx", "bat", "cmd", "ps1", "psm1", "vbs", "vbe",
    "js", "jse", "wsf", "wsh", "hta", "lnk", "msi", "a3x", "au3", "csproj", "vbproj", "proj",
    "targets", "props", "resx", "config", "py", "pyw", "jar",
];

/// 走訪時整個略過的目錄名稱：大量正常雜訊且不會放可執行內容。
const SKIP_DIR_NAMES: &[&str] = &["node_modules", ".git", "__pycache__", ".cargo", ".rustup"];

/// 安裝程式常解壓到 Temp 的執行期 DLL，不算 P6。
const RUNTIME_DLL_PREFIXES: &[&str] =
    &["msvcp", "vcruntime", "api-ms-win-", "ucrtbase", "concrt", "mfc", "vcomp", "msvcr", "d3dcompiler"];

#[derive(Debug, Clone)]
pub struct FileScanOptions {
    pub roots: Vec<PathBuf>,
    /// 對所有檔案跑 YARA，不只可執行內容。
    pub full: bool,
    /// 超過這個大小的檔案不跑 YARA（零填充檢查仍會做）。
    pub max_yara_size: u64,
    /// 有資料時，使用者可寫入位置的 .sys 會比對 LOLDrivers（BYOVD 攻擊前常先把驅動放在 Temp）。
    pub drivers: Option<Arc<DriverFeed>>,
}

#[derive(Debug, Default, Clone, serde::Serialize)]
pub struct FileScanStats {
    pub files_seen: u64,
    pub files_cached: u64,
    pub yara_scanned: u64,
    pub hashed: u64,
    pub errors: u64,
    pub cancelled: bool,
}

/// 單一檔案的結果：(命中, 可寫入快取的乾淨鍵)。
type FileResult = (Vec<Finding>, Option<(u64, FileKey)>);

struct Ctx<'a> {
    rules: &'a RuleSet,
    env: &'a ScanEnv,
    opts: &'a FileScanOptions,
    yara_scanned: AtomicU64,
    hashed: AtomicU64,
    errors: AtomicU64,
}

/// 掃描檔案。`cache` 為 None 時不使用快取；有傳入時會略過乾淨且未變動的檔案，
/// 並回傳這次掃描後的新快取（取消時回傳 None，避免存下不完整的結果）。
pub fn scan_files(
    rules: &RuleSet,
    env: &ScanEnv,
    opts: &FileScanOptions,
    progress: &ScanProgress,
    cache: Option<&ScanCache>,
) -> (Vec<Finding>, FileScanStats, Option<ScanCache>) {
    let mut findings = Vec::new();
    let mut files: Vec<(PathBuf, FileKey)> = Vec::new();
    let ctx = Ctx {
        rules,
        env,
        opts,
        yara_scanned: AtomicU64::new(0),
        hashed: AtomicU64::new(0),
        errors: AtomicU64::new(0),
    };
    let quarantine = env.quarantine_root.as_path();

    progress.set_stage(Stage::Enumerating);
    'roots: for root in &opts.roots {
        let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
            !(e.file_type().is_dir() && should_skip_dir(e, quarantine))
        });
        for entry in walker {
            if progress.is_cancelled() {
                break 'roots;
            }
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    ctx.errors.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            };
            if entry.file_type().is_dir() {
                progress.set_current(&entry.path().to_string_lossy());
                check_directory(entry.path(), rules, env, &mut findings);
            } else if entry.file_type().is_file() {
                match entry.metadata().ok().and_then(|m| FileKey::from_metadata(&m)) {
                    Some(k) => {
                        files.push((entry.into_path(), k));
                        progress.files_total.fetch_add(1, Ordering::Relaxed);
                    }
                    None => {
                        ctx.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }
    progress.findings.fetch_add(findings.len() as u64, Ordering::Relaxed);

    progress.set_stage(Stage::ScanningFiles);
    let results: Vec<FileResult> = files
        .par_iter()
        .map_init(
            || {
                let mut s = yara_x::Scanner::new(&rules.yara);
                s.set_timeout(Duration::from_secs(30));
                s
            },
            |scanner, (path, key)| {
                if progress.is_cancelled() {
                    return (Vec::new(), None);
                }
                let id = path_id(&path.to_string_lossy().to_lowercase());
                // 驅動檔不走快取：情資每天更新，昨天乾淨的驅動今天可能已被列入
                let driver_file = opts.drivers.is_some() && is_sys(path);
                if !driver_file && cache.is_some_and(|c| c.is_clean(id, *key)) {
                    progress.files_cached.fetch_add(1, Ordering::Relaxed);
                    progress.files_done.fetch_add(1, Ordering::Relaxed);
                    return (Vec::new(), Some((id, *key)));
                }
                progress.set_current(&path.to_string_lossy());
                let (found, ok) = scan_file(path, key.size, scanner, &ctx);
                progress.files_done.fetch_add(1, Ordering::Relaxed);
                progress.findings.fetch_add(found.len() as u64, Ordering::Relaxed);
                let clean = (ok && found.is_empty()).then_some((id, *key));
                (found, clean)
            },
        )
        .collect();

    let cancelled = progress.is_cancelled();
    let mut clean_keys = Vec::with_capacity(results.len());
    for (f, c) in results {
        findings.extend(f);
        if let Some(c) = c {
            clean_keys.push(c);
        }
    }
    let new_cache = match (cache, cancelled) {
        (Some(c), false) => Some(c.rebuilt(clean_keys)),
        _ => None,
    };

    let stats = FileScanStats {
        files_seen: files.len() as u64,
        files_cached: progress.files_cached.load(Ordering::Relaxed),
        yara_scanned: ctx.yara_scanned.into_inner(),
        hashed: ctx.hashed.into_inner(),
        errors: ctx.errors.into_inner(),
        cancelled,
    };
    (findings, stats, new_cache)
}

fn should_skip_dir(e: &DirEntry, quarantine: &Path) -> bool {
    let name = e.file_name().to_string_lossy().to_lowercase();
    SKIP_DIR_NAMES.contains(&name.as_str()) || is_within_or_eq(e.path(), quarantine)
}

/// 回傳（命中, 是否完整掃描成功）。讀取失敗的檔案不寫入快取。
fn scan_file(path: &Path, size: u64, scanner: &mut yara_x::Scanner<'_>, ctx: &Ctx<'_>) -> (Vec<Finding>, bool) {
    let (rules, env, opts) = (ctx.rules, ctx.env, ctx.opts);
    let mut ok = true;
    let mut out = Vec::new();
    let path_str = path.to_string_lossy();
    let file_target = || Target::File { path: path.to_path_buf() };

    for p in &rules.path_patterns {
        if p.regex.is_match(&path_str) {
            out.push(Finding {
                rule: "ioc:path".into(),
                subject: None,
                severity: Severity::High,
                target: file_target(),
                detail: format!("{}（{}）", p.note, p.source),
            });
        }
    }

    if let Some(f) = check_protected_cache_dirs(path, env) {
        out.push(f);
    }
    if let Some(f) = check_system_dll_in_temp(path, env) {
        out.push(f);
    }

    if let Some(feed) = &opts.drivers
        && is_sys(path)
        && size <= MAX_DRIVER_SIZE
    {
        match fs::read(path) {
            Ok(data) => {
                ctx.hashed.fetch_add(1, Ordering::Relaxed);
                if let Some(f) = match_driver(feed, &data, &file_target(), "") {
                    out.push(f);
                    // 只有真的在使用者可寫入的位置才加 D1；--path 掃 System32\drivers、Program Files 時不能把正常驅動升成高
                    if crate::scan::drivers::user_writable(env, &path.to_string_lossy()) {
                        out.push(Finding {
                            rule: "D1".into(),
                            subject: None,
                            severity: Severity::Medium,
                            target: file_target(),
                            detail: "已知驅動被放在使用者可寫入的位置，常見於 BYOVD 攻擊載入前的暫存".into(),
                        });
                    }
                }
            }
            Err(_) => {
                ctx.errors.fetch_add(1, Ordering::Relaxed);
                ok = false;
            }
        }
    }

    let padded = size > 50 * MB && is_zero_padded(path, size).unwrap_or(false);
    if padded {
        out.push(Finding {
            rule: "F1".into(),
            subject: None,
            severity: Severity::Medium,
            target: file_target(),
            detail: format!("{} MB 且取樣位置全為 0x00（Binary Padding，用來超過掃描大小上限）", size / MB),
        });
    }

    let hash_wanted = !rules.hashes.is_empty()
        && match &rules.hash_sizes {
            Some(sizes) => sizes.contains(&size),
            None => size <= 64 * MB,
        };
    if hash_wanted {
        match sha256_file(path) {
            Ok(h) => {
                ctx.hashed.fetch_add(1, Ordering::Relaxed);
                if let Some(k) = rules.hashes.get(&h) {
                    out.push(Finding {
                        rule: "ioc:sha256".into(),
                        subject: None,
                        severity: Severity::Critical,
                        target: file_target(),
                        detail: format!("已知惡意雜湊：{}（{}，{}）", k.info.file, k.info.role, k.source),
                    });
                }
            }
            Err(_) => {
                ctx.errors.fetch_add(1, Ordering::Relaxed);
                ok = false;
            }
        }
    }

    let executable = is_yara_candidate(path, size);
    if executable && zone_id(path) == Some(0) {
        out.push(Finding {
            rule: "F5".into(),
            subject: None,
            severity: Severity::High,
            target: file_target(),
            detail: "下載來源標記被寫成 ZoneId=0（本機檔案不會有這個標記，常見於繞過 SmartScreen）".into(),
        });
    }

    if renpy::is_script(path) && size <= opts.max_yara_size {
        match renpy::check_script(path) {
            // 引擎自帶的更新程式本來就會連網、啟動外部程式
            Ok(Some((Severity::Medium, _))) if is_renpy_engine(path) => {}
            Ok(Some((severity, detail))) => {
                out.push(Finding { rule: "F6".into(), subject: None, severity, target: file_target(), detail })
            }
            Ok(None) => {}
            Err(_) => {
                ctx.errors.fetch_add(1, Ordering::Relaxed);
                ok = false;
            }
        }
    }

    if size <= opts.max_yara_size && (opts.full || padded || executable) && !is_own_rule_file(path, rules) {
        match scanner.scan_file(path) {
            Ok(results) => {
                ctx.yara_scanned.fetch_add(1, Ordering::Relaxed);
                let file_name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
                for rule in results.matching_rules() {
                    if !filename_constraint_ok(&rule, &file_name) {
                        continue;
                    }
                    out.push(Finding {
                        rule: format!("yara:{}", rule.identifier()),
                        subject: None,
                        severity: yara_severity(&rule),
                        target: file_target(),
                        detail: meta_str(&rule, "description").unwrap_or_default(),
                    });
                }
            }
            Err(_) => {
                ctx.errors.fetch_add(1, Ordering::Relaxed);
                ok = false;
            }
        }
    }
    (out, ok)
}

/// 內容和這次載入的 YARA 規則檔完全相同。比對內容而不是路徑，別的檔案放進 rules/ 一樣會掃。
fn is_own_rule_file(path: &Path, rules: &RuleSet) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("yar"))
        && sha256_file(path).is_ok_and(|h| rules.yara_file_hashes.contains(&h))
}

/// YARA 規則可用 `filename = "setup.py"` 限定只在特定檔名時算數。
fn filename_constraint_ok(rule: &yara_x::Rule, file_name: &str) -> bool {
    match meta_str(rule, "filename") {
        Some(want) => want.eq_ignore_ascii_case(file_name),
        None => true,
    }
}

fn meta_str(rule: &yara_x::Rule, key: &str) -> Option<String> {
    rule.metadata().find_map(|(k, v)| match (k == key, v) {
        (true, yara_x::MetaValue::String(s)) => Some(s.to_string()),
        _ => None,
    })
}

fn is_yara_candidate(path: &Path, size: u64) -> bool {
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    if SCRIPT_OR_BINARY_EXT.contains(&ext.as_str()) {
        return true;
    }
    // 副檔名被改過的 PE 檔
    size <= 32 * MB && has_mz_header(path)
}

/// 檔案的 `Zone.Identifier` 串流裡的 ZoneId；沒有這個串流（本機檔案）回傳 None。
fn zone_id(path: &Path) -> Option<u32> {
    let mut stream = path.as_os_str().to_os_string();
    stream.push(":Zone.Identifier");
    let mut text = Vec::new();
    File::open(stream).ok()?.take(4096).read_to_end(&mut text).ok()?;
    parse_zone_id(&String::from_utf8_lossy(&text))
}

fn parse_zone_id(text: &str) -> Option<u32> {
    text.lines().find_map(|line| {
        let (key, value) = line.split_once('=')?;
        key.trim().eq_ignore_ascii_case("ZoneId").then(|| value.trim().parse().ok())?
    })
}

/// 路徑是否在遊戲的 `renpy\common\` 底下（引擎自帶的腳本）。
fn is_renpy_engine(path: &Path) -> bool {
    path.parent().is_some_and(|d| norm(d).ends_with(r"\renpy\common"))
}

fn is_sys(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("sys"))
}

fn has_mz_header(path: &Path) -> bool {
    let mut buf = [0u8; 2];
    File::open(path).and_then(|mut f| f.read_exact(&mut buf)).is_ok() && &buf == b"MZ"
}

/// F1：開頭、1 MB、中間、結尾前各取 4 KB，全為零即視為填充檔。
pub fn is_zero_padded(path: &Path, size: u64) -> std::io::Result<bool> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 4096];
    for offset in [0, MB, size / 2, size.saturating_sub(8192)] {
        if offset + 4096 > size {
            continue;
        }
        f.seek(SeekFrom::Start(offset))?;
        f.read_exact(&mut buf)?;
        if buf.iter().any(|&b| b != 0) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}

/// S2：系統快取／DPAPI 目錄底下出現建置專案或 MSBuild。命中對象是整個子資料夾。
fn check_protected_cache_dirs(path: &Path, env: &ScanEnv) -> Option<Finding> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let ext = path.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    if !(matches!(ext.as_str(), "csproj" | "wsf" | "sln") || name == "msbuild.exe") {
        return None;
    }
    let roots = [
        env.local_appdata.join(r"Microsoft\Windows\Caches"),
        env.local_appdata.join(r"Microsoft\Windows\INetCache"),
        env.local_appdata.join(r"Microsoft\Windows\WebCache"),
        env.appdata.join(r"Microsoft\Protect"),
    ];
    for root in roots {
        if let Some(rel) = strip_prefix_ci(path, &root) {
            let mut comps = rel.components();
            comps.next()?;
            let target = if comps.next().is_some() {
                // 用實際路徑的大小寫組出子資料夾，不用環境變數的寫法
                let pkg: PathBuf = path.components().take(root.components().count() + 1).collect();
                Target::Directory { path: pkg }
            } else {
                Target::File { path: path.to_path_buf() }
            };
            return Some(Finding {
                rule: "S2".into(),
                subject: None,
                severity: Severity::High,
                target,
                detail: format!("系統快取目錄 {} 底下出現建置專案檔 {name}", root.display()),
            });
        }
    }
    None
}

/// P6：%TEMP% 底下出現與 System32 系統元件同名的 DLL。
fn check_system_dll_in_temp(path: &Path, env: &ScanEnv) -> Option<Finding> {
    if !is_within(path, &env.temp) {
        return None;
    }
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    if !name.ends_with(".dll") || RUNTIME_DLL_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return None;
    }
    if !env.system32.join(&name).exists() {
        return None;
    }
    Some(Finding {
        rule: "P6".into(),
        subject: None,
        severity: Severity::Medium,
        target: Target::File { path: path.to_path_buf() },
        detail: format!("暫存目錄出現與系統元件同名的 {name}"),
    })
}

fn check_directory(dir: &Path, rules: &RuleSet, env: &ScanEnv, out: &mut Vec<Finding>) {
    if let Some(source) = rules.known_dirs.get(&norm(dir)) {
        out.push(Finding {
            rule: "ioc:dir".into(),
            subject: None,
            severity: Severity::Critical,
            target: Target::Directory { path: dir.to_path_buf() },
            detail: format!("已知惡意常駐／暫存目錄（{source}）"),
        });
    }

    let name = dir.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    if name == "renpy"
        && let Some(parent) = dir.parent()
    {
        check_renpy_lure(parent, out);
    }

    let depth = [&env.local_appdata, &env.appdata]
        .iter()
        .filter_map(|root| strip_prefix_ci(dir, root))
        .map(|rel| rel.components().count())
        .min();
    if matches!(depth, Some(1..=4)) && !is_within_or_eq(dir, &env.temp) {
        check_tamper(dir, out);
    }
}

/// F2：Ren'Py 遊戲套件出現安裝程式與額外資料目錄。
fn check_renpy_lure(game_dir: &Path, out: &mut Vec<Finding>) {
    let target = Target::Directory { path: game_dir.to_path_buf() };
    if game_dir.join("Setup.exe").is_file() && game_dir.join("setup.py").is_file() {
        out.push(Finding {
            rule: "F2".into(),
            subject: None,
            severity: Severity::Medium,
            target: target.clone(),
            detail: "Ren'Py 遊戲根目錄多出 Setup.exe + setup.py（Ren'Py 遊戲不需要安裝程式）".into(),
        });
    }
    let data = game_dir.join("data");
    if let Ok(entries) = fs::read_dir(&data) {
        let hidden = entries
            .filter_map(|e| e.ok())
            .any(|e| e.file_name().to_string_lossy().starts_with('.') && e.path().is_file());
        if hidden {
            out.push(Finding {
                rule: "F2-data".into(),
                subject: None,
                severity: Severity::Medium,
                target,
                detail: "Ren'Py 套件的 data/ 內有點開頭的隱藏檔（常見於外部解密金鑰）".into(),
            });
        }
    }
}

/// S4（timestomp）與 S6（全部唯讀），只看目錄下第一層檔案。
fn check_tamper(dir: &Path, out: &mut Vec<Finding>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let metas: Vec<fs::Metadata> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .collect();
    if metas.len() < 3 {
        return;
    }
    let target = Target::Directory { path: dir.to_path_buf() };

    if metas.iter().all(|m| m.permissions().readonly()) {
        out.push(Finding {
            rule: "S6".into(),
            subject: None,
            severity: Severity::Low,
            target: target.clone(),
            detail: format!("{} 個檔案全部設成唯讀", metas.len()),
        });
    }

    let Ok(created) = fs::metadata(dir).and_then(|m| m.created()) else { return };
    let recent = SystemTime::now().duration_since(created).is_ok_and(|d| d < days(30));
    if !recent {
        return;
    }
    let mtimes: Vec<SystemTime> = metas.iter().filter_map(|m| m.modified().ok()).collect();
    if mtimes.len() != metas.len() {
        return;
    }
    let all_older = mtimes.iter().all(|t| created.duration_since(*t).is_ok_and(|d| d > days(7)));
    let (min, max) = (mtimes.iter().min().copied(), mtimes.iter().max().copied());
    let spread = match (min, max) {
        (Some(a), Some(b)) => b.duration_since(a).unwrap_or_default(),
        _ => Duration::ZERO,
    };
    if all_older && spread > days(30) {
        out.push(Finding {
            rule: "S4".into(),
            subject: None,
            severity: Severity::Medium,
            target,
            detail: "目錄是最近建立的，但內部檔案時間全部早一週以上且分散超過一個月（疑似偽造時間）".into(),
        });
    }
}

fn days(n: u64) -> Duration {
    Duration::from_secs(n * 86_400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zone_id_parsing() {
        assert_eq!(parse_zone_id("[ZoneTransfer]\r\nZoneId=0\r\n"), Some(0));
        assert_eq!(parse_zone_id("[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://x.invalid/?ZoneId=0\r\n"), Some(3));
        assert_eq!(parse_zone_id("[ZoneTransfer]\nzoneid = 0"), Some(0));
        assert_eq!(parse_zone_id("ZoneId=x"), None);
        assert_eq!(parse_zone_id(""), None);
    }

    #[test]
    fn engine_scripts_are_recognised_by_folder() {
        assert!(is_renpy_engine(Path::new(r"C:\Games\demo\renpy\common\00updater.rpyc")));
        assert!(!is_renpy_engine(Path::new(r"C:\Games\demo\game\script.rpyc")));
        assert!(!is_renpy_engine(Path::new(r"C:\Games\demo\norenpy\common\x.rpyc")));
    }
}
