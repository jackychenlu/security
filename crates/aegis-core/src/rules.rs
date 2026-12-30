//! 載入 repo 內的 YARA 規則、IOC JSON 與允許清單。

use crate::env::{ScanEnv, norm};
use crate::finding::Severity;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct IocFile {
    name: String,
    #[serde(default)]
    hashes_sha256: Vec<IocHash>,
    #[serde(default)]
    scheduled_tasks: Vec<IocTask>,
    #[serde(default)]
    paths: IocPaths,
    #[serde(default)]
    path_patterns_regex: Vec<IocPattern>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct IocHash {
    pub sha256: String,
    pub file: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub role: String,
}

#[derive(Debug, Deserialize)]
struct IocTask {
    name: String,
}

#[derive(Debug, Deserialize, Default)]
struct IocPaths {
    #[serde(default)]
    persistence_dirs: Vec<String>,
    #[serde(default)]
    staging_dirs: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct IocPattern {
    pattern: String,
    #[serde(default)]
    note: String,
}

#[derive(Debug, Deserialize)]
struct AllowEntry {
    path_regex: String,
    reason: String,
}

pub struct PathPattern {
    pub regex: Regex,
    pub note: String,
    pub source: String,
}

pub struct KnownHash {
    pub info: IocHash,
    pub source: String,
}

pub struct RuleSet {
    /// 所有規則檔內容與掃描邏輯版本的雜湊，用來判斷快取是否還有效。
    pub fingerprint: String,
    pub yara: yara_x::Rules,
    pub yara_rule_count: usize,
    /// 載入的 YARA 規則檔的 SHA-256。規則檔寫著惡意程式的特徵，`--full` 掃到時不能命中自己。
    pub yara_file_hashes: HashSet<String>,
    pub hashes: HashMap<String, KnownHash>,
    /// 只對大小相符的檔案算雜湊，避免對整個 AppData 做 SHA-256。
    /// 有任何一筆雜湊沒標大小時為 None，代表要對所有候選檔算雜湊。
    pub hash_sizes: Option<HashSet<u64>>,
    pub path_patterns: Vec<PathPattern>,
    /// 小寫、含開頭反斜線的排程完整路徑。
    pub task_names: HashMap<String, String>,
    /// 正規化（小寫）後的已知惡意目錄 → 來源案例。
    pub known_dirs: HashMap<String, String>,
    allow: Vec<(Regex, String)>,
}

impl RuleSet {
    /// `root` 是 repo 根目錄，底下要有 `rules/yara/`、`iocs/`。
    pub fn load(root: &Path, env: &ScanEnv) -> Result<Self> {
        let yara_dir = root.join("rules").join("yara");
        let (yara, yara_rule_count, yara_file_hashes) = compile_yara(&yara_dir)?;

        let mut hashes = HashMap::new();
        let mut sizes = HashSet::new();
        let mut all_sized = true;
        let mut path_patterns = Vec::new();
        let mut task_names = HashMap::new();
        let mut known_dirs = HashMap::new();

        let ioc_dir = root.join("iocs");
        for path in sorted_files(&ioc_dir, "json")? {
            let text = fs::read_to_string(&path).with_context(|| format!("讀取 {}", path.display()))?;
            let ioc: IocFile =
                serde_json::from_str(&text).with_context(|| format!("解析 {}", path.display()))?;
            for h in ioc.hashes_sha256 {
                match h.size {
                    Some(s) => {
                        sizes.insert(s);
                    }
                    None => all_sized = false,
                }
                hashes.insert(
                    h.sha256.to_ascii_lowercase(),
                    KnownHash { info: h, source: ioc.name.clone() },
                );
            }
            for p in ioc.path_patterns_regex {
                let regex = Regex::new(&p.pattern)
                    .with_context(|| format!("{} 的正規式無效：{}", path.display(), p.pattern))?;
                path_patterns.push(PathPattern { regex, note: p.note, source: ioc.name.clone() });
            }
            for t in ioc.scheduled_tasks {
                let name = if t.name.starts_with('\\') { t.name } else { format!("\\{}", t.name) };
                task_names.insert(name.to_lowercase(), ioc.name.clone());
            }
            for d in ioc.paths.persistence_dirs.iter().chain(ioc.paths.staging_dirs.iter()) {
                known_dirs.insert(norm(Path::new(&env.expand(d))), ioc.name.clone());
            }
        }

        let mut allow = Vec::new();
        let allow_path = root.join("rules").join("allowlist.json");
        if allow_path.exists() {
            let entries: Vec<AllowEntry> = serde_json::from_str(&fs::read_to_string(&allow_path)?)
                .with_context(|| format!("解析 {}", allow_path.display()))?;
            for e in entries {
                allow.push((Regex::new(&e.path_regex)?, e.reason));
            }
        }

        Ok(Self {
            fingerprint: fingerprint(root)?,
            yara,
            yara_rule_count,
            yara_file_hashes,
            hashes,
            hash_sizes: all_sized.then_some(sizes),
            path_patterns,
            task_names,
            known_dirs,
            allow,
        })
    }

    /// 命中允許清單時回傳原因。
    pub fn allowed(&self, s: &str) -> Option<&str> {
        self.allow.iter().find(|(r, _)| r.is_match(s)).map(|(_, reason)| reason.as_str())
    }
}

fn fingerprint(root: &Path) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(crate::cache::SCAN_LOGIC_VERSION.to_le_bytes());
    h.update(env!("CARGO_PKG_VERSION").as_bytes());
    let mut files = sorted_files(&root.join("rules").join("yara"), "yar")?;
    files.extend(sorted_files(&root.join("iocs"), "json")?);
    let allow = root.join("rules").join("allowlist.json");
    if allow.exists() {
        files.push(allow);
    }
    for f in files {
        h.update(f.file_name().unwrap_or_default().to_string_lossy().as_bytes());
        h.update(fs::read(&f)?);
    }
    Ok(hex::encode(h.finalize()))
}

fn sorted_files(dir: &Path, ext: &str) -> Result<Vec<PathBuf>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut v: Vec<PathBuf> = fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e.eq_ignore_ascii_case(ext)))
        .collect();
    v.sort();
    Ok(v)
}

fn compile_yara(dir: &Path) -> Result<(yara_x::Rules, usize, HashSet<String>)> {
    use sha2::{Digest, Sha256};
    let files = sorted_files(dir, "yar")?;
    let mut compiler = yara_x::Compiler::new();
    let mut count = 0;
    let mut file_hashes = HashSet::new();
    for path in &files {
        let src = fs::read_to_string(path).with_context(|| format!("讀取 {}", path.display()))?;
        // 每個檔案一個命名空間，避免不同案例的規則名稱衝突
        let ns = path.file_stem().unwrap_or_default().to_string_lossy().into_owned();
        compiler.new_namespace(&ns);
        let origin = path.display().to_string();
        if let Err(e) = compiler.add_source(yara_x::SourceCode::from(src.as_str()).with_origin(origin)) {
            bail!("YARA 規則編譯失敗：\n{e}");
        }
        count += src.matches("\nrule ").count() + usize::from(src.starts_with("rule "));
        file_hashes.insert(hex::encode(Sha256::digest(src.as_bytes())));
    }
    Ok((compiler.build(), count, file_hashes))
}

/// YARA 規則 meta 的 severity 欄位；沒寫就當中。
pub fn yara_severity(rule: &yara_x::Rule) -> Severity {
    for (key, value) in rule.metadata() {
        if key == "severity"
            && let yara_x::MetaValue::String(s) = value
            && let Some(sev) = Severity::parse(s)
        {
            return sev;
        }
    }
    Severity::Medium
}

/// 從目前目錄和執行檔位置往上找含 `rules/yara` 的目錄。
pub fn find_repo_root() -> Option<PathBuf> {
    let mut starts = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = std::env::current_exe() {
        starts.push(exe);
    }
    for start in starts {
        let mut cur: Option<&Path> = Some(start.as_path());
        while let Some(dir) = cur {
            if dir.join("rules").join("yara").is_dir() {
                return Some(dir.to_path_buf());
            }
            cur = dir.parent();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_rules_and_iocs_load() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");
        let rs = RuleSet::load(&root, &ScanEnv::from_system()).expect("規則應能載入");
        assert!(rs.yara_rule_count >= 7, "YARA 規則數 {}", rs.yara_rule_count);
        assert!(rs.hashes.contains_key(
            "7123e1514b939b165985560057fe3c761440a9fff9783a3b84e861fd2888d4ab"
        ));
        assert!(rs.task_names.contains_key("\\indexsyncagent"));
        assert!(!rs.path_patterns.is_empty());
        assert!(rs.hash_sizes.is_some());
    }
}
