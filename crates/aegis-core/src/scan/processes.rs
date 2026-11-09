//! 執行中程序檢查：detection-heuristics.md 的 P1、P2。

use crate::env::is_within;
use crate::finding::{Finding, Severity, Target};
use std::path::{Path, PathBuf};
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const SCRIPT_PARENTS: &[&str] =
    &["wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"];

fn env_path(name: &str, fallback: &str) -> PathBuf {
    std::env::var_os(name).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback))
}

/// MSBuild 的正常安裝位置。一律以系統目錄為根比對，
/// 不用「路徑任何地方含有 \dotnet\sdk\」這種寫法，否則在使用者目錄仿造同名資料夾就能繞過。
fn msbuild_roots() -> Vec<PathBuf> {
    let windir = env_path("WINDIR", r"C:\Windows");
    let pf = env_path("ProgramFiles", r"C:\Program Files");
    let pf86 = env_path("ProgramFiles(x86)", r"C:\Program Files (x86)");
    let mut roots = vec![
        windir.join(r"Microsoft.NET\Framework"),
        windir.join(r"Microsoft.NET\Framework64"),
    ];
    for base in [&pf, &pf86] {
        roots.push(base.join("Microsoft Visual Studio"));
        roots.push(base.join("MSBuild"));
        roots.push(base.join(r"dotnet\sdk"));
    }
    roots
}

fn msbuild_location_ok(exe: &Path, roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| is_within(exe, r))
}

pub fn scan_processes() -> Vec<Finding> {
    let Ok(mut sys) = System::new() else { return Vec::new() };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    let roots = msbuild_roots();
    let mut out = Vec::new();
    for (pid, proc_) in sys.processes() {
        let name = proc_.name().to_string_lossy().to_lowercase();
        if name != "msbuild.exe" {
            continue;
        }
        let target = Target::Process {
            pid: pid.as_u32(),
            name: proc_.name().to_string_lossy().into_owned(),
            exe: proc_.exe().map(Path::to_path_buf),
            start_time: proc_.start_time(),
        };
        if let Some(parent) = proc_.parent().and_then(|pp| sys.process(pp)) {
            let pname = parent.name().to_string_lossy().to_lowercase();
            if SCRIPT_PARENTS.contains(&pname.as_str()) {
                out.push(Finding {
                    rule: "P1".into(),
                    subject: None,
                    severity: Severity::High,
                    target: target.clone(),
                    detail: format!("MSBuild 由 {pname} 啟動（正常建置不會由腳本宿主或 Office 啟動）"),
                });
            }
        }
        if let Some(exe) = proc_.exe()
            && !msbuild_location_ok(exe, &roots)
        {
            out.push(Finding {
                rule: "P2".into(),
                subject: None,
                severity: Severity::High,
                target,
                detail: format!("MSBuild 從非標準位置執行：{}", exe.display()),
            });
        }
    }
    out
}

/// 用來確認「要結束的程序」仍是當初判定的那一個：PID 會被系統重複使用。
#[derive(Debug, Clone)]
pub struct ProcessId {
    pub pid: u32,
    pub name: String,
    pub start_time: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum TerminateResult {
    Killed,
    /// 程序已結束，或 PID 已被其他程序重複使用，不處理。
    Gone,
    Failed,
}

/// 名稱與啟動時間都相符才結束，避免判定後到確認前 PID 被別的程序拿去用而誤殺。
pub fn terminate(id: &ProcessId) -> TerminateResult {
    let Ok(mut sys) = System::new() else { return TerminateResult::Failed };
    let spid = sysinfo::Pid::from_u32(id.pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[spid]), true);
    match sys.process(spid) {
        Some(p)
            if p.start_time() == id.start_time
                && p.name().to_string_lossy().eq_ignore_ascii_case(&id.name) =>
        {
            if p.kill() { TerminateResult::Killed } else { TerminateResult::Failed }
        }
        _ => TerminateResult::Gone,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msbuild_locations() {
        let roots = vec![PathBuf::from(r"C:\Program Files\Microsoft Visual Studio"), PathBuf::from(r"C:\Program Files\dotnet\sdk")];
        assert!(msbuild_location_ok(
            Path::new(r"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"),
            &roots
        ));
        assert!(!msbuild_location_ok(
            Path::new(r"C:\Users\x\AppData\Local\Microsoft\Windows\Caches\X\MSBuild.exe"),
            &roots
        ));
        // 在使用者目錄仿造標準路徑片段不能過關
        assert!(!msbuild_location_ok(Path::new(r"C:\Users\x\AppData\Roaming\dotnet\sdk\MSBuild.exe"), &roots));
        assert!(!msbuild_location_ok(
            Path::new(r"C:\Users\x\AppData\Local\x\MSBuild\Current\Bin\MSBuild.exe"),
            &roots
        ));
    }

    #[test]
    fn terminate_skips_reused_pid() {
        // 自己的 PID，但啟動時間故意不符：應視為已被重複使用而不處理
        let me = ProcessId { pid: std::process::id(), name: "whatever.exe".into(), start_time: 1 };
        assert_eq!(terminate(&me), TerminateResult::Gone);
    }
}
