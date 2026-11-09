//! Aegis 防毒核心：掃描、判定、隔離與還原。

pub mod env;
pub mod finding;
pub mod quarantine;
pub mod rules;

pub mod scan {
    pub mod files;
    pub mod persistence;
    pub mod processes;
}

pub mod win {
    pub mod tasks;
}

use env::{ScanEnv, norm};
use finding::{Finding, Severity, Target, Verdict, aggregate};
use quarantine::{Entry, Quarantine};
use rules::RuleSet;
use scan::files::{FileScanOptions, FileScanStats};
use serde::Serialize;
use std::path::PathBuf;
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
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self { roots: None, full: false, files: true, persistence: true, processes: true }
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
    pub warnings: Vec<String>,
    pub roots: Vec<PathBuf>,
    pub duration_ms: u128,
}

pub fn run_scan(rules: &RuleSet, env: &ScanEnv, opts: &ScanOptions) -> ScanReport {
    let start = Instant::now();
    let mut findings: Vec<Finding> = Vec::new();
    let mut warnings = Vec::new();
    let mut file_stats = FileScanStats::default();
    let roots = opts.roots.clone().unwrap_or_else(|| env.default_roots());

    if opts.processes {
        findings.extend(scan::processes::scan_processes());
    }
    if opts.persistence {
        let (f, w) = scan::persistence::scan_persistence(rules, env);
        findings.extend(f);
        warnings.extend(w);
    }
    if opts.files {
        let fopts = FileScanOptions { roots: roots.clone(), full: opts.full, max_yara_size: 512 * 1024 * 1024 };
        let (f, s) = scan::files::scan_files(rules, env, &fopts);
        findings.extend(f);
        file_stats = s;
    }

    let mut verdicts = Vec::new();
    let mut allowed = Vec::new();
    for v in aggregate(findings) {
        let reason = rules
            .allowed(&v.target.display_path())
            .or_else(|| v.findings.iter().find_map(|f| rules.allowed(&f.detail)));
        match reason {
            Some(r) => allowed.push(AllowedVerdict { reason: r.to_string(), verdict: v }),
            None => verdicts.push(v),
        }
    }
    ScanReport { verdicts, allowed, file_stats, warnings, roots, duration_ms: start.elapsed().as_millis() }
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
    let mut out = CleanOutcome::default();
    let selected: Vec<&Verdict> = verdicts.iter().filter(|v| v.severity >= min).collect();

    let dirs: Vec<PathBuf> = selected
        .iter()
        .filter_map(|v| match &v.target {
            Target::Directory { path } => Some(path.clone()),
            _ => None,
        })
        .collect();
    let inside_selected_dir = |p: &PathBuf| {
        let np = norm(p);
        dirs.iter().any(|d| {
            let nd = norm(d);
            np != nd && np.starts_with(&format!("{nd}\\"))
        })
    };
    let file_paths: Vec<PathBuf> = selected
        .iter()
        .filter_map(|v| match &v.target {
            Target::File { path } | Target::Directory { path } => Some(path.clone()),
            _ => None,
        })
        .collect();

    // 1. 結束被判定的程序，以及執行檔位在要隔離路徑內的程序（否則檔案被鎖住移不走）
    let mut pids: Vec<(u32, String)> = selected
        .iter()
        .filter_map(|v| match &v.target {
            Target::Process { pid, name, .. } => Some((*pid, name.clone())),
            _ => None,
        })
        .collect();
    pids.extend(processes_running_from(&file_paths));
    pids.sort();
    pids.dedup_by_key(|p| p.0);
    for (pid, name) in pids {
        if scan::processes::terminate(pid) {
            out.terminated.push((pid, name));
        } else {
            out.failures.push((format!("程序 {name} (pid {pid})"), "結束失敗，可能需要系統管理員權限".into()));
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

fn processes_running_from(paths: &[PathBuf]) -> Vec<(u32, String)> {
    if paths.is_empty() {
        return Vec::new();
    }
    let prefixes: Vec<String> = paths.iter().map(|p| norm(p)).collect();
    let Ok(mut sys) = System::new() else { return Vec::new() };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    sys.processes()
        .iter()
        .filter_map(|(pid, p)| {
            let exe = norm(p.exe()?);
            prefixes
                .iter()
                .any(|pre| exe == *pre || exe.starts_with(&format!("{pre}\\")))
                .then(|| (pid.as_u32(), p.name().to_string_lossy().into_owned()))
        })
        .collect()
}
