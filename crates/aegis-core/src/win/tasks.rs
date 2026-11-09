//! 工作排程器 COM API。用 API 而不是解析 `schtasks` 輸出，避免中文系統的編碼與欄位名稱問題。

use anyhow::{Context, Result, bail};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
};
use windows::Win32::System::TaskScheduler::{
    ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_ENUM_HIDDEN, TASK_LOGON_GROUP,
    TASK_LOGON_INTERACTIVE_TOKEN, TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD, TASK_LOGON_S4U,
    TASK_LOGON_SERVICE_ACCOUNT, TASK_LOGON_TYPE, TaskScheduler,
};
use windows::Win32::System::Variant::VARIANT;
use windows::core::BSTR;

#[derive(Debug, Clone)]
pub struct TaskInfo {
    /// 完整路徑，例如 `\IndexSyncAgent` 或 `\Microsoft\Windows\...\X`。
    pub path: String,
    pub xml: String,
}

fn service() -> Result<ITaskService> {
    unsafe {
        // 已經以其他模式初始化時會回傳 RPC_E_CHANGED_MODE，仍可繼續使用
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        let svc: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).context("建立 TaskScheduler")?;
        let empty = VARIANT::default();
        svc.Connect(&empty, &empty, &empty, &empty).context("連線工作排程器")?;
        Ok(svc)
    }
}

/// 列出目前帳號看得到的所有排程（含隱藏排程）。沒有權限的資料夾直接略過。
pub fn list_tasks() -> Result<Vec<TaskInfo>> {
    let svc = service()?;
    let root = unsafe { svc.GetFolder(&BSTR::from("\\")) }.context("開啟排程根目錄")?;
    let mut out = Vec::new();
    walk(&root, &mut out);
    Ok(out)
}

fn walk(folder: &ITaskFolder, out: &mut Vec<TaskInfo>) {
    unsafe {
        if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            let count = tasks.Count().unwrap_or(0);
            for i in 1..=count {
                let Ok(task) = tasks.get_Item(&VARIANT::from(i)) else { continue };
                let path = task.Path().map(|b| b.to_string()).unwrap_or_default();
                let xml = task.Xml().map(|b| b.to_string()).unwrap_or_default();
                out.push(TaskInfo { path, xml });
            }
        }
        if let Ok(subs) = folder.GetFolders(0) {
            let count = subs.Count().unwrap_or(0);
            for i in 1..=count {
                if let Ok(sub) = subs.get_Item(&VARIANT::from(i)) {
                    walk(&sub, out);
                }
            }
        }
    }
}

fn split(path: &str) -> (String, String) {
    match path.rfind('\\') {
        Some(0) | None => ("\\".to_string(), path.trim_start_matches('\\').to_string()),
        Some(i) => (path[..i].to_string(), path[i + 1..].to_string()),
    }
}

pub fn delete_task(path: &str) -> Result<()> {
    let svc = service()?;
    let (folder, name) = split(path);
    unsafe {
        let f = svc.GetFolder(&BSTR::from(folder.as_str())).with_context(|| format!("開啟 {folder}"))?;
        f.DeleteTask(&BSTR::from(name.as_str()), 0).with_context(|| format!("刪除排程 {path}"))?;
    }
    Ok(())
}

/// 依備份 XML 的 Principal 決定註冊時的登入方式，讓還原後的排程維持原本的執行身分。
fn logon_from_xml(xml: &str) -> Result<(TASK_LOGON_TYPE, Option<String>)> {
    let principal = tag(xml, "Principal").unwrap_or_default();
    let user = tag(&principal, "UserId");
    let group = tag(&principal, "GroupId");
    let logon = tag(&principal, "LogonType").unwrap_or_default();
    if let Some(g) = group {
        return Ok((TASK_LOGON_GROUP, Some(g)));
    }
    let is_service = user.as_deref().is_some_and(|u| {
        matches!(u.to_ascii_uppercase().as_str(), "S-1-5-18" | "S-1-5-19" | "S-1-5-20" | "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE")
    });
    Ok(match logon.as_str() {
        _ if is_service || logon == "ServiceAccount" => (TASK_LOGON_SERVICE_ACCOUNT, user),
        "S4U" => (TASK_LOGON_S4U, user),
        "Password" => bail!("原排程以儲存的密碼執行，還原需要重新輸入密碼，請手動用工作排程器匯入備份 XML"),
        "InteractiveTokenOrPassword" => (TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD, user),
        _ => (TASK_LOGON_INTERACTIVE_TOKEN, user),
    })
}

/// 用備份的 XML 重新註冊排程（還原用）。
pub fn register_task(path: &str, xml: &str) -> Result<()> {
    let (logon, user) = logon_from_xml(xml)?;
    let svc = service()?;
    let (folder, name) = split(path);
    let empty = VARIANT::default();
    let user_v = user.as_deref().map(VARIANT::from).unwrap_or_default();
    unsafe {
        let f = svc.GetFolder(&BSTR::from(folder.as_str())).with_context(|| format!("開啟 {folder}"))?;
        f.RegisterTask(&BSTR::from(name.as_str()), &BSTR::from(xml), TASK_CREATE_OR_UPDATE.0, &user_v, &empty, logon, &empty)
            .with_context(|| format!("註冊排程 {path}"))?;
    }
    Ok(())
}

/// 從排程 XML 取出所有 Exec 動作的（執行檔, 參數）。
pub fn exec_actions(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    // 開頭標籤可能帶屬性，例如 <Exec id="A1">
    while let Some(start) = find_open_tag(rest, "Exec") {
        let after = &rest[start..];
        let end = after.find("</Exec>").unwrap_or(after.len());
        let block = &after[..end];
        let cmd = tag(block, "Command").unwrap_or_default();
        let args = tag(block, "Arguments").unwrap_or_default();
        out.push((unescape(&cmd), unescape(&args)));
        rest = &after[end..];
    }
    out
}

/// 回傳 `<name>` 或 `<name 屬性…>` 開頭標籤結束後的位置。
fn find_open_tag(s: &str, name: &str) -> Option<usize> {
    let open = format!("<{name}");
    let mut from = 0;
    while let Some(i) = s[from..].find(&open) {
        let at = from + i + open.len();
        match s[at..].chars().next() {
            Some('>') => return Some(at + 1),
            Some(c) if c.is_whitespace() => return s[at..].find('>').map(|j| at + j + 1),
            _ => from = at,
        }
    }
    None
}

fn tag(block: &str, name: &str) -> Option<String> {
    let close = format!("</{name}>");
    let s = find_open_tag(block, name)?;
    let e = block[s..].find(&close)? + s;
    Some(block[s..e].trim().to_string())
}

fn unescape(s: &str) -> String {
    s.replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_exec_actions() {
        let xml = r#"<Actions><Exec><Command>C:\WINDOWS\system32\wscript.exe</Command><Arguments>//B &quot;C:\x\a.wsf&quot;</Arguments></Exec></Actions>"#;
        let a = exec_actions(xml);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].0, r"C:\WINDOWS\system32\wscript.exe");
        assert_eq!(a[0].1, r#"//B "C:\x\a.wsf""#);
    }

    #[test]
    fn parses_exec_with_attributes() {
        let xml = r#"<Actions Context="Author"><Exec id="A1"><Command>wscript.exe</Command><Arguments>a.wsf</Arguments></Exec></Actions>"#;
        assert_eq!(exec_actions(xml), vec![("wscript.exe".to_string(), "a.wsf".to_string())]);
    }

    #[test]
    fn logon_type_follows_backup_principal() {
        let sys = r#"<Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>"#;
        assert_eq!(logon_from_xml(sys).unwrap().0, TASK_LOGON_SERVICE_ACCOUNT);
        let s4u = r#"<Principal id="Author"><UserId>me</UserId><LogonType>S4U</LogonType></Principal>"#;
        assert_eq!(logon_from_xml(s4u).unwrap(), (TASK_LOGON_S4U, Some("me".into())));
        let pw = r#"<Principal id="Author"><UserId>me</UserId><LogonType>Password</LogonType></Principal>"#;
        assert!(logon_from_xml(pw).is_err());
        assert_eq!(logon_from_xml("<Task/>").unwrap().0, TASK_LOGON_INTERACTIVE_TOKEN);
    }

    #[test]
    fn splits_task_path() {
        assert_eq!(split(r"\NetHost"), ("\\".into(), "NetHost".into()));
        assert_eq!(split(r"\A\B\C"), (r"\A\B".into(), "C".into()));
    }
}
