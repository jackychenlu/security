//! 工作排程器 COM API。用 API 而不是解析 `schtasks` 輸出，避免中文系統的編碼與欄位名稱問題。

use anyhow::{Context, Result};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx,
};
use windows::Win32::System::TaskScheduler::{
    ITaskFolder, ITaskService, TASK_CREATE_OR_UPDATE, TASK_ENUM_HIDDEN,
    TASK_LOGON_INTERACTIVE_TOKEN, TaskScheduler,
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

/// 用備份的 XML 重新註冊排程（還原用）。
pub fn register_task(path: &str, xml: &str) -> Result<()> {
    let svc = service()?;
    let (folder, name) = split(path);
    let empty = VARIANT::default();
    unsafe {
        let f = svc.GetFolder(&BSTR::from(folder.as_str())).with_context(|| format!("開啟 {folder}"))?;
        f.RegisterTask(
            &BSTR::from(name.as_str()),
            &BSTR::from(xml),
            TASK_CREATE_OR_UPDATE.0,
            &empty,
            &empty,
            TASK_LOGON_INTERACTIVE_TOKEN,
            &empty,
        )
        .with_context(|| format!("註冊排程 {path}"))?;
    }
    Ok(())
}

/// 從排程 XML 取出所有 Exec 動作的（執行檔, 參數）。
pub fn exec_actions(xml: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<Exec>") {
        let after = &rest[start + 6..];
        let end = after.find("</Exec>").unwrap_or(after.len());
        let block = &after[..end];
        let cmd = tag(block, "Command").unwrap_or_default();
        let args = tag(block, "Arguments").unwrap_or_default();
        out.push((unescape(&cmd), unescape(&args)));
        rest = &after[end..];
    }
    out
}

fn tag(block: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let s = block.find(&open)? + open.len();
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
    fn splits_task_path() {
        assert_eq!(split(r"\NetHost"), ("\\".into(), "NetHost".into()));
        assert_eq!(split(r"\A\B\C"), (r"\A\B".into(), "C".into()));
    }
}
