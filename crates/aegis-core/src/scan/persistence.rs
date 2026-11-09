//! 常駐點檢查：排程、Run 機碼、啟動資料夾（triage-playbook 步驟 2–3）。

use crate::env::ScanEnv;
use crate::finding::{Finding, Severity, Target};
use crate::rules::RuleSet;
use crate::win::tasks;
use std::fs;
use winreg::RegKey;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ};
use winreg::types::FromRegValue;

const SCRIPT_HOSTS: &[&str] = &["wscript.exe", "cscript.exe", "mshta.exe"];
const SCRIPT_EXT: &[&str] = &[".wsf", ".js", ".jse", ".vbs", ".vbe", ".hta"];
const STARTUP_SCRIPT_EXT: &[&str] =
    &["wsf", "js", "jse", "vbs", "vbe", "hta", "bat", "cmd", "ps1", "scr"];

pub const RUN_KEYS: &[(&str, &str)] = &[
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
];

pub fn hive(name: &str) -> RegKey {
    RegKey::predef(if name == "HKLM" { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER })
}

pub fn scan_persistence(rules: &RuleSet, env: &ScanEnv) -> (Vec<Finding>, Vec<String>) {
    let mut out = Vec::new();
    let mut warnings = Vec::new();
    match tasks::list_tasks() {
        Ok(list) => {
            for t in list {
                check_task(&t, rules, env, &mut out);
            }
        }
        Err(e) => warnings.push(format!("無法列出排程：{e:#}")),
    }
    check_run_keys(rules, env, &mut out);
    check_startup_folders(env, &mut out);
    (out, warnings)
}

fn basename(cmd: &str) -> String {
    let c = cmd.trim().trim_matches('"').to_lowercase();
    c.rsplit(['\\', '/']).next().unwrap_or(&c).to_string()
}

/// 命令列是否「用腳本宿主執行使用者資料夾內的腳本」（規則 S1）。
fn script_host_with_user_script(cmd: &str, args: &str, env: &ScanEnv) -> bool {
    let exe = basename(cmd);
    let args_l = args.to_lowercase();
    SCRIPT_HOSTS.contains(&exe.as_str())
        && SCRIPT_EXT.iter().any(|e| args_l.contains(e))
        && env.is_user_writable(&env.expand(args))
}

pub fn check_task(t: &tasks::TaskInfo, rules: &RuleSet, env: &ScanEnv, out: &mut Vec<Finding>) {
    let target = Target::ScheduledTask { path: t.path.clone() };
    if let Some(src) = rules.task_names.get(&t.path.to_lowercase()) {
        out.push(Finding {
            rule: "ioc:task".into(),
            subject: None,
            severity: Severity::Critical,
            target: target.clone(),
            detail: format!("已知惡意排程名稱（{src}）"),
        });
    }
    for (cmd, args) in tasks::exec_actions(&t.xml) {
        let cmd_x = env.expand(&cmd);
        let args_x = env.expand(&args);
        let full = format!("{cmd_x} {args_x}");
        if script_host_with_user_script(&cmd_x, &args_x, env) {
            out.push(Finding {
                rule: "S1".into(),
                subject: Some(cmd_x.clone()),
                severity: Severity::High,
                target: target.clone(),
                detail: format!("排程以腳本宿主執行使用者資料夾內的腳本：{full}"),
            });
        }
        let exe = basename(&cmd_x);
        let args_l = args_x.to_lowercase();
        if matches!(exe.as_str(), "powershell.exe" | "pwsh.exe")
            && (args_l.contains("-enc") || args_l.contains("-encodedcommand"))
        {
            out.push(Finding {
                rule: "S1-psenc".into(),
                subject: Some(cmd_x.clone()),
                severity: Severity::Medium,
                target: target.clone(),
                detail: format!("排程執行編碼過的 PowerShell：{full}"),
            });
        }
        for p in &rules.path_patterns {
            if p.regex.is_match(&full) {
                out.push(Finding {
                    rule: "ioc:path".into(),
                    subject: Some(cmd_x.clone()),
                    severity: Severity::High,
                    target: target.clone(),
                    detail: format!("排程動作命中路徑 IOC：{}（{}）", p.note, p.source),
                });
            }
        }
        if !t.path.to_lowercase().starts_with("\\microsoft\\") && env.is_user_writable(&cmd_x) {
            out.push(Finding {
                rule: "S1-userdir".into(),
                subject: Some(cmd_x.clone()),
                severity: Severity::Low,
                target: target.clone(),
                detail: format!("排程執行使用者資料夾內的程式：{full}"),
            });
        }
    }
}

fn check_run_keys(rules: &RuleSet, env: &ScanEnv, out: &mut Vec<Finding>) {
    for (h, path) in RUN_KEYS {
        let Ok(key) = hive(h).open_subkey_with_flags(path, KEY_READ) else { continue };
        for (name, value) in key.enum_values().filter_map(|v| v.ok()) {
            let Ok(data) = String::from_reg_value(&value) else { continue };
            let target = Target::RunValue { hive: h.to_string(), key: path.to_string(), name: name.clone() };
            let data_x = env.expand(&data);
            let (cmd, args) = split_command(&data_x);
            if script_host_with_user_script(&cmd, &args, env) {
                out.push(Finding {
                    rule: "R1".into(),
                    subject: Some(cmd.clone()),
                    severity: Severity::High,
                    target: target.clone(),
                    detail: format!("Run 機碼以腳本宿主執行使用者資料夾內的腳本：{data_x}"),
                });
            }
            if cmd.to_lowercase().starts_with(&env.temp.to_string_lossy().to_lowercase()) {
                out.push(Finding {
                    rule: "R2".into(),
                    subject: Some(cmd.clone()),
                    severity: Severity::Medium,
                    target: target.clone(),
                    detail: format!("Run 機碼指向暫存目錄：{data_x}"),
                });
            }
            for p in &rules.path_patterns {
                if p.regex.is_match(&data_x) {
                    out.push(Finding {
                        rule: "ioc:path".into(),
                        subject: Some(cmd.clone()),
                        severity: Severity::High,
                        target: target.clone(),
                        detail: format!("Run 機碼命中路徑 IOC：{}（{}）", p.note, p.source),
                    });
                }
            }
        }
    }
}

/// 拆出命令列的執行檔與參數（處理有引號與沒引號兩種寫法）。
pub fn split_command(s: &str) -> (String, String) {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('"') {
        match rest.find('"') {
            Some(i) => (rest[..i].to_string(), rest[i + 1..].trim().to_string()),
            None => (rest.to_string(), String::new()),
        }
    } else {
        // 沒引號時以第一個 .exe 為界，路徑中可能有空白。
        // 直接在原字串的位元組上找：轉小寫會改變非 ASCII 字元的長度，位置會對不上。
        let exe_at = s.as_bytes().windows(4).position(|w| w.eq_ignore_ascii_case(b".exe"));
        match exe_at {
            Some(i) => (s[..i + 4].to_string(), s[i + 4..].trim().to_string()),
            None => match s.split_once(' ') {
                Some((a, b)) => (a.to_string(), b.trim().to_string()),
                None => (s.to_string(), String::new()),
            },
        }
    }
}

fn check_startup_folders(env: &ScanEnv, out: &mut Vec<Finding>) {
    let dirs = [
        env.appdata.join(r"Microsoft\Windows\Start Menu\Programs\Startup"),
        env.program_data.join(r"Microsoft\Windows\Start Menu\Programs\StartUp"),
    ];
    for dir in dirs {
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        for e in entries.filter_map(|e| e.ok()) {
            let p = e.path();
            let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if STARTUP_SCRIPT_EXT.contains(&ext.as_str()) {
                out.push(Finding {
                    rule: "ST1".into(),
                    subject: None,
                    severity: Severity::Medium,
                    target: Target::File { path: p.clone() },
                    detail: "啟動資料夾內的腳本，每次登入都會執行".into(),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_quoted_and_unquoted_commands() {
        assert_eq!(
            split_command(r#""C:\Program Files\a.exe" /x"#),
            (r"C:\Program Files\a.exe".into(), "/x".into())
        );
        assert_eq!(
            split_command(r"C:\Windows\System32\wscript.exe //B C:\x\y.wsf"),
            (r"C:\Windows\System32\wscript.exe".into(), r"//B C:\x\y.wsf".into())
        );
        // 小寫後長度會變的字元（İ 2 位元組 → 3 位元組）不能讓切割位置錯位或 panic
        assert_eq!(split_command(r"C:\İİ\a.EXE x"), (r"C:\İİ\a.EXE".into(), "x".into()));
    }
}
