//! Aegis 防毒核心：掃描、判定、隔離與還原。

pub mod cache;
pub mod defender;
pub mod env;
pub mod feeds;
pub mod finding;
pub mod pe;
pub mod progress;
pub mod quarantine;
pub mod rules;

pub mod scan {
    pub mod drivers;
    pub mod files;
    pub mod persistence;
    pub mod processes;
    pub mod renpy;
}

pub mod win {
    pub mod tasks;
}

use env::{ScanEnv, is_within, is_within_or_eq};
use cache::ScanCache;
use finding::{Finding, Severity, Target, Verdict, aggregate};
use progress::{ScanProgress, Stage};
use quarantine::{Entry, Quarantine};
use rules::RuleSet;
use scan::drivers::DriverScanStats;
use scan::files::{FileScanOptions, FileScanStats};
use scan::processes::{ProcessId, TerminateResult};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// None＝預設範圍（ScanEnv::default_roots）。
    pub roots: Option<Vec<PathBuf>>,
    pub full: bool,
    pub files: bool,
    pub persistence: bool,
    pub processes: bool,
    /// 檢查核心驅動（LOLDrivers 比對與位置檢查）。
    pub drivers: bool,
    /// 使用增量快取，略過上次掃過、乾淨且未變動的檔案。`full` 模式一律不用快取。
    pub use_cache: bool,
    /// 掃描前把超過一天的威脅情資重新下載。預設關閉，由命令列與介面開啟，測試不連網。
    pub update_feeds: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            roots: None,
            full: false,
            files: true,
            persistence: true,
            processes: true,
            drivers: true,
            use_cache: true,
            update_feeds: false,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct AllowedVerdict {
    pub verdict: Verdict,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ScanReport {
    pub verdicts: Vec<Verdict>,
    /// 命中規則但在允許清單內的項目，列出來方便檢查允許清單是否過寬。
    pub allowed: Vec<AllowedVerdict>,
    pub file_stats: FileScanStats,
    pub driver_stats: Option<DriverScanStats>,
    pub warnings: Vec<String>,
    pub roots: Vec<PathBuf>,
    pub duration_ms: u128,
}

pub fn run_scan(rules: &RuleSet, env: &ScanEnv, opts: &ScanOptions, progress: &ScanProgress) -> ScanReport {
    let start = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut warnings = Vec::new();
    let mut file_stats = FileScanStats::default();
    let roots = match &opts.roots {
        Some(r) => r.iter().map(|p| env::long_path(p)).collect(),
        None => env.default_roots(),
    };

    if opts.processes && !progress.is_cancelled() {
        progress.set_stage(Stage::Processes);
        findings.extend(scan::processes::scan_processes());
    }
    if opts.persistence && !progress.is_cancelled() {
        progress.set_stage(Stage::Persistence);
        let (f, w) = scan::persistence::scan_persistence(rules, env);
        findings.extend(f);
        warnings.extend(w);
    }
    let mut feed = None;
    if (opts.drivers || opts.files) && !progress.is_cancelled() {
        // 只掃檔案時用本機現有的情資比對 .sys，不為此連網下載（約 36 MB）；掃驅動才更新
        if opts.update_feeds && opts.drivers {
            progress.set_stage(Stage::Updating);
            if let Some(Err(e)) = feeds::refresh_drivers_if_stale(env, feeds::MAX_FEED_AGE) {
                warnings.push(format!("LOLDrivers 更新失敗，改用本機現有資料：{e:#}"));
            }
        }
        feed = feeds::load_drivers(env).map(Arc::new);
    }
    let mut driver_stats = None;
    if opts.drivers && !progress.is_cancelled() {
        progress.set_stage(Stage::Drivers);
        if feed.is_none() {
            warnings.push("沒有 LOLDrivers 資料，驅動只做位置檢查；請執行 aegis update".into());
        }
        let (f, s) = scan::drivers::scan_drivers(env, feed.as_deref());
        progress.findings.fetch_add(f.len() as u64, std::sync::atomic::Ordering::Relaxed);
        findings.extend(f);
        driver_stats = Some(s);
    }
    if opts.files && !progress.is_cancelled() {
        let fopts = FileScanOptions {
            roots: roots.clone(),
            full: opts.full,
            max_yara_size: 512 * 1024 * 1024,
            drivers: feed.clone(),
        };
        let use_cache = opts.use_cache && !opts.full;
        let cache = use_cache.then(|| ScanCache::load(&env.cache_path, &rules.fingerprint));
        let (f, s, new_cache) = scan::files::scan_files(rules, env, &fopts, progress, cache.as_ref());
        // 只有掃預設範圍時才更新快取：只掃部分路徑時重建會把其他位置的紀錄丟掉
        if opts.roots.is_none()
            && let Some(c) = new_cache
            && let Err(e) = c.save(&env.cache_path)
        {
            warnings.push(format!("無法寫入掃描快取：{e:#}"));
        }
        findings.extend(f);
        file_stats = s;
    }
    progress.set_stage(Stage::Done);

    let mut verdicts = Vec::new();
    let mut allowed = Vec::new();
    for v in aggregate(findings) {
        // 已知惡意（IOC）不受允許清單影響；其餘只比對對象路徑與實際執行的程式路徑
        let reason = if v.severity >= Severity::Critical {
            None
        } else {
            rules.allowed(&v.target.display_path()).or_else(|| {
                v.findings.iter().filter_map(|f| f.subject.as_deref()).find_map(|s| rules.allowed(s))
            })
        };
        match reason {
            Some(r) => allowed.push(AllowedVerdict { reason: r.to_string(), verdict: v }),
            None => verdicts.push(v),
        }
    }
    ScanReport { verdicts, allowed, file_stats, driver_stats, warnings, roots, duration_ms: start.elapsed().as_millis() }
}

#[derive(Debug, Default, Serialize)]
pub struct CleanOutcome {
    pub isolated: Vec<Entry>,
    pub terminated: Vec<(u32, String)>,
    pub failures: Vec<(String, String)>,
    /// 位在另一個要隔離的目錄裡、隨目錄一起處理的項目數。
    pub covered_by_parent: usize,
}

/// 處理強度 ≥ `min` 的判定：結束程序 → 刪排程與 Run 機碼（備份）→ 隔離目錄與檔案。
pub fn clean(verdicts: &[Verdict], min: Severity, q: &Quarantine) -> CleanOutcome {
    let selected: Vec<&Verdict> = verdicts.iter().filter(|v| v.severity >= min).collect();
    clean_selected(&selected, q)
}

/// 處理指定的判定（介面上勾選的項目），順序與 `clean` 相同。
pub fn clean_selected(selected: &[&Verdict], q: &Quarantine) -> CleanOutcome {
    let mut out = CleanOutcome::default();
    let selected: Vec<&Verdict> = selected.to_vec();

    let dirs: Vec<PathBuf> = selected
        .iter()
        .filter_map(|v| match &v.target {
            Target::Directory { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    let inside_selected_dir = |p: &PathBuf| dirs.iter().any(|d| is_within(p, d));
    let file_paths: Vec<PathBuf> = selected
        .iter()
        .filter_map(|v| match &v.target {
            Target::File { path } | Target::Directory { path } => Some(path.clone()),
            _ => None,
        })
        .collect();

    // 1. 結束被判定的程序，以及執行檔位在要隔離路徑內的程序（否則檔案被鎖住移不走）
    let mut procs: Vec<ProcessId> = selected
        .iter()
        .filter_map(|v| match &v.target {
            Target::Process { pid, name, start_time, .. } => {
                Some(ProcessId { pid: *pid, name: name.clone(), start_time: *start_time })
            }
            _ => None,
        })
        .collect();
    procs.extend(processes_running_from(&file_paths));
    procs.sort_by_key(|p| p.pid);
    procs.dedup_by_key(|p| p.pid);
    for p in procs {
        match scan::processes::terminate(&p) {
            TerminateResult::Killed => out.terminated.push((p.pid, p.name)),
            TerminateResult::Gone => {}
            TerminateResult::Failed => out.failures.push((
                format!("程序 {} (pid {})", p.name, p.pid),
                "結束失敗，可能需要系統管理員權限".into(),
            )),
        }
    }
    if !out.terminated.is_empty() {
        std::thread::sleep(std::time::Duration::from_millis(500));
    }

    // 2. 排程與 Run 機碼先處理，避免清檔途中被重新啟動；3. 目錄先於檔案
    let rank = |t: &Target| match t {
        Target::Process { .. } => 0,
        Target::ScheduledTask { .. } => 1,
        Target::RunValue { .. } => 2,
        Target::Directory { .. } => 3,
        Target::File { .. } => 4,
        // 驅動只回報，隔離時會回傳處理指引
        Target::Driver { .. } => 5,
    };
    let mut ordered: Vec<&Verdict> =
        selected.into_iter().filter(|v| !matches!(v.target, Target::Process { .. })).collect();
    ordered.sort_by_key(|v| rank(&v.target));

    for v in ordered {
        if let Target::File { path } | Target::Directory { path } = &v.target
            && inside_selected_dir(path)
        {
            out.covered_by_parent += 1;
            continue;
        }
        match q.isolate(v) {
            Ok(e) => out.isolated.push(e),
            Err(e) => out.failures.push((v.target.display_path(), format!("{e:#}"))),
        }
    }
    out
}

fn processes_running_from(paths: &[PathBuf]) -> Vec<ProcessId> {
    if paths.is_empty() {
        return Vec::new();
    }
    let Ok(mut sys) = System::new() else { return Vec::new() };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    sys.processes()
        .iter()
        .filter_map(|(pid, p)| {
            let exe = p.exe()?;
            paths.iter().any(|root| is_within_or_eq(exe, root)).then(|| ProcessId {
                pid: pid.as_u32(),
                name: p.name().to_string_lossy().into_owned(),
                start_time: p.start_time(),
            })
        })
        .collect()
}
