//! 執行中程序檢查：detection-heuristics.md 的 P1、P2。

use crate::finding::{Finding, Severity, Target};
use std::path::Path;
use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

const SCRIPT_PARENTS: &[&str] =
    &["wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"];

/// MSBuild 的正常安裝位置（小寫、不含磁碟代號以外的變數）。
fn msbuild_location_ok(exe: &Path) -> bool {
    let p = exe.to_string_lossy().to_lowercase();
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()).to_lowercase();
    p.starts_with(&format!(r"{windir}\microsoft.net\framework"))
        || p.contains(r"\microsoft visual studio\")
        || p.contains(r"\dotnet\sdk\")
        || p.contains(r"\msbuild\current\bin\")
}

pub fn scan_processes() -> Vec<Finding> {
    let Ok(mut sys) = System::new() else { return Vec::new() };
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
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
        };
        if let Some(parent) = proc_.parent().and_then(|pp| sys.process(pp)) {
            let pname = parent.name().to_string_lossy().to_lowercase();
            if SCRIPT_PARENTS.contains(&pname.as_str()) {
                out.push(Finding {
                    rule: "P1".into(),
                    severity: Severity::High,
                    target: target.clone(),
                    detail: format!("MSBuild 由 {pname} 啟動（正常建置不會由腳本宿主或 Office 啟動）"),
                });
            }
        }
        if let Some(exe) = proc_.exe()
            && !msbuild_location_ok(exe)
        {
            out.push(Finding {
                rule: "P2".into(),
                severity: Severity::High,
                target,
                detail: format!("MSBuild 從非標準位置執行：{}", exe.display()),
            });
        }
    }
    out
}

/// 結束程序。成功回傳 true。
pub fn terminate(pid: u32) -> bool {
    let Ok(mut sys) = System::new() else { return false };
    let spid = sysinfo::Pid::from_u32(pid);
    sys.refresh_processes(ProcessesToUpdate::Some(&[spid]), true);
    sys.process(spid).is_some_and(|p| p.kill())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn msbuild_locations() {
        assert!(msbuild_location_ok(Path::new(
            r"C:\Program Files\Microsoft Visual Studio\2022\Community\MSBuild\Current\Bin\MSBuild.exe"
        )));
        assert!(!msbuild_location_ok(Path::new(
            r"C:\Users\x\AppData\Local\Microsoft\Windows\Caches\X\MSBuild.exe"
        )));
    }
}
