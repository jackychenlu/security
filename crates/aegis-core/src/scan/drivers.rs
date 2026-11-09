//! 驅動程式掃描（BYOVD：自帶有漏洞的驅動）。
//!
//! 來源：登錄檔的驅動服務、System32\drivers 內的 .sys、目前已載入的驅動。
//! 以 LOLDrivers 的檔案 SHA-256 與 Authenticode SHA-256 比對；另外檢查驅動是否放在使用者可寫入的位置。
//! Defender 依賴的微軟封鎖清單一季才更新一次，且為相容性刻意保留部分驅動不封鎖，這裡補上這段落差。

use crate::env::{ScanEnv, norm};
use crate::feeds::{DriverEntry, DriverFeed, HashKind};
use crate::finding::{Finding, Severity, Target};
use crate::pe::authentihash_sha256;
use rayon::prelude::*;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use winreg::RegKey;
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};

/// 超過這個大小的驅動不讀（目前最大的顯示卡驅動約 100 MB）。
pub const MAX_DRIVER_SIZE: u64 = 256 * 1024 * 1024;

#[derive(Debug, Default, Clone, Serialize)]
pub struct DriverScanStats {
    pub drivers: usize,
    /// 已載入的驅動數；None 表示無法取得（權限不足）。
    pub loaded: Option<usize>,
    pub hashed: usize,
    /// 服務登錄了但檔案不存在。
    pub missing: usize,
    pub errors: usize,
    pub feed_hashes: usize,
    pub feed_fetched_unix: Option<u64>,
}

#[derive(Debug, Default)]
struct DriverInfo {
    path: PathBuf,
    services: Vec<ServiceInfo>,
    loaded: bool,
    in_drivers_dir: bool,
}

#[derive(Debug, Clone)]
struct ServiceInfo {
    name: String,
    /// 0 開機、1 系統、2 自動、3 需要時、4 停用。
    start: Option<u32>,
    running: Option<bool>,
}

impl ServiceInfo {
    fn describe(&self) -> String {
        let start = match self.start {
            Some(0) => "開機時載入",
            Some(1) => "系統啟動時載入",
            Some(2) => "自動載入",
            Some(3) => "需要時才載入",
            Some(4) => "已停用",
            _ => "啟動方式不明",
        };
        let state = match self.running {
            Some(true) => "，目前執行中",
            Some(false) => "，目前未執行",
            None => "",
        };
        format!("服務 {}：{start}{state}", self.name)
    }
}

pub fn scan_drivers(env: &ScanEnv, feed: Option<&DriverFeed>) -> (Vec<Finding>, DriverScanStats) {
    let windir = env.system32.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut stats = DriverScanStats {
        feed_hashes: feed.map_or(0, DriverFeed::hash_count),
        feed_fetched_unix: feed.map(|f| f.fetched_unix),
        ..Default::default()
    };
    let mut map: BTreeMap<String, DriverInfo> = BTreeMap::new();
    fn entry(map: &mut BTreeMap<String, DriverInfo>, path: PathBuf) -> &mut DriverInfo {
        map.entry(norm(&path)).or_insert_with(|| DriverInfo { path, ..Default::default() })
    }

    for (service, path) in service_drivers(&windir) {
        entry(&mut map, path).services.push(service);
    }
    // 一般權限拿不到核心載入清單，但可以向服務管理員查詢狀態
    let scm = Scm::connect();
    if let Some(scm) = &scm {
        for d in map.values_mut() {
            for s in &mut d.services {
                s.running = scm.running(&s.name);
                if s.running == Some(true) {
                    d.loaded = true;
                }
            }
        }
    }
    let drivers_dir = env.system32.join("drivers");
    if let Ok(rd) = fs::read_dir(&drivers_dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("sys")) {
                entry(&mut map, p).in_drivers_dir = true;
            }
        }
    }
    // 系統管理員才拿得到；拿不到時靠上面的服務狀態，沒有服務的驅動（極少數）載入狀態不明
    let kernel_list = loaded_drivers(&windir);
    let have_kernel_list = kernel_list.is_some();
    for p in kernel_list.into_iter().flatten() {
        entry(&mut map, p).loaded = true;
    }
    stats.drivers = map.len();
    if have_kernel_list || scm.is_some() {
        stats.loaded = Some(map.values().filter(|d| d.loaded).count());
    }

    let list: Vec<DriverInfo> = map.into_values().collect();
    let results: Vec<(Vec<Finding>, Outcome)> = list.par_iter().map(|d| check(d, env, feed)).collect();
    let mut findings = Vec::new();
    for (f, o) in results {
        findings.extend(f);
        match o {
            Outcome::Hashed => stats.hashed += 1,
            Outcome::Missing => stats.missing += 1,
            Outcome::Error => stats.errors += 1,
            Outcome::Skipped => {}
        }
    }
    (findings, stats)
}

enum Outcome {
    Hashed,
    Missing,
    Error,
    Skipped,
}

fn check(d: &DriverInfo, env: &ScanEnv, feed: Option<&DriverFeed>) -> (Vec<Finding>, Outcome) {
    let target = Target::Driver { path: d.path.clone(), service: d.services.first().map(|s| s.name.clone()) };
    let mut out = Vec::new();
    let path_str = d.path.to_string_lossy();
    let registered = !d.services.is_empty() || d.loaded;
    if registered && user_writable(env, &path_str) {
        out.push(Finding {
            rule: "D1".into(),
            subject: None,
            severity: Severity::Medium,
            target: target.clone(),
            detail: "驅動位於使用者可寫入的位置；正常驅動在 System32\\drivers 或 Program Files 底下".into(),
        });
    }
    let Some(feed) = feed else { return (out, Outcome::Skipped) };
    let size = match fs::metadata(&d.path) {
        Ok(m) => m.len(),
        Err(_) => return (out, if d.in_drivers_dir { Outcome::Error } else { Outcome::Missing }),
    };
    if size > MAX_DRIVER_SIZE {
        return (out, Outcome::Skipped);
    }
    let data = match fs::read(&d.path) {
        Ok(b) => b,
        Err(_) => return (out, Outcome::Error),
    };
    let mut state: Vec<String> = d.services.iter().map(ServiceInfo::describe).collect();
    if d.loaded && d.services.iter().all(|s| s.running != Some(true)) {
        state.push("目前已載入".into());
    }
    if let Some(f) = match_driver(feed, &data, &target, &state.join("；")) {
        out.push(f);
    }
    (out, Outcome::Hashed)
}

/// 以 LOLDrivers 比對驅動內容，命中時回傳對應強度的 Finding。
/// 惡意＝確定；有漏洞且已驗證＝中（合法軟體也會帶，搭配位置等其他規則才升級）；未驗證＝低。
pub fn match_driver(feed: &DriverFeed, data: &[u8], target: &Target, state: &str) -> Option<Finding> {
    let sha = hex::encode(Sha256::digest(data));
    let auth = authentihash_sha256(data);
    let (e, kind) = feed.lookup(&sha, auth.as_deref())?;
    Some(feed_finding(e, kind, target, state))
}

fn feed_finding(e: &DriverEntry, kind: HashKind, target: &Target, state: &str) -> Finding {
    let url = format!("https://www.loldrivers.io/drivers/{}/", e.id);
    let state = if state.is_empty() { String::new() } else { format!("（{state}）") };
    let (rule, severity, what) = if e.malicious {
        ("lol:malicious", Severity::Critical, "LOLDrivers 列為惡意驅動")
    } else if e.verified {
        ("lol:vulnerable", Severity::Medium, "LOLDrivers 列為有漏洞的驅動，可被用來關閉防毒或取得核心權限")
    } else {
        ("lol:unverified", Severity::Low, "LOLDrivers 列為有漏洞的驅動（尚未經 LOLDrivers 驗證）")
    };
    Finding {
        rule: rule.into(),
        subject: None,
        severity,
        target: target.clone(),
        detail: format!("{}：{what}，比對 {}{state} {url}", e.name, kind.label()),
    }
}

pub(crate) fn user_writable(env: &ScanEnv, p: &str) -> bool {
    env.is_user_writable(p) || p.to_lowercase().contains(r"\windows\temp\")
}

/// 服務管理員連線，只要求查詢權限（一般使用者即可）。
struct Scm(windows::Win32::System::Services::SC_HANDLE);

impl Scm {
    fn connect() -> Option<Self> {
        use windows::Win32::System::Services::{OpenSCManagerW, SC_MANAGER_CONNECT};
        // SAFETY: 參數皆為 None／常數，回傳的 handle 由 Drop 關閉
        unsafe { OpenSCManagerW(None, None, SC_MANAGER_CONNECT) }.ok().map(Scm)
    }

    fn running(&self, name: &str) -> Option<bool> {
        use windows::Win32::System::Services::{
            CloseServiceHandle, OpenServiceW, QueryServiceStatus, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
            SERVICE_STATUS,
        };
        use windows::core::HSTRING;
        // SAFETY: handle 在本函式內開啟並關閉，status 是本地變數
        unsafe {
            let h = OpenServiceW(self.0, &HSTRING::from(name), SERVICE_QUERY_STATUS).ok()?;
            let mut status = SERVICE_STATUS::default();
            let ok = QueryServiceStatus(h, &mut status).is_ok();
            let _ = CloseServiceHandle(h);
            ok.then_some(status.dwCurrentState == SERVICE_RUNNING)
        }
    }
}

impl Drop for Scm {
    fn drop(&mut self) {
        // SAFETY: handle 來自 OpenSCManagerW，只關閉一次
        unsafe {
            let _ = windows::Win32::System::Services::CloseServiceHandle(self.0);
        }
    }
}

/// 登錄檔中 Type 為核心驅動（1）或檔案系統驅動（2）的服務。
fn service_drivers(windir: &Path) -> Vec<(ServiceInfo, PathBuf)> {
    let Ok(services) =
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services", KEY_READ)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for name in services.enum_keys().flatten() {
        let Ok(k) = services.open_subkey_with_flags(&name, KEY_READ) else { continue };
        let Ok(ty) = k.get_value::<u32, _>("Type") else { continue };
        if ty & 0x3 == 0 {
            continue;
        }
        let image: String = k.get_value("ImagePath").unwrap_or_default();
        let path = resolve_image_path(&image, &name, windir);
        let start = k.get_value::<u32, _>("Start").ok();
        out.push((ServiceInfo { name, start, running: None }, path));
    }
    out
}

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then(|| &s[prefix.len()..])
}

/// 把服務 ImagePath 或核心回報的驅動路徑轉成一般檔案路徑。
pub fn resolve_image_path(raw: &str, service: &str, windir: &Path) -> PathBuf {
    let s = raw.trim().trim_matches('"');
    if s.is_empty() {
        return windir.join("System32").join("drivers").join(format!("{service}.sys"));
    }
    let s = strip_ci(s, r"\??\").unwrap_or(s);
    for prefix in [r"\SystemRoot\", r"%SystemRoot%\", r"%windir%\"] {
        if let Some(rest) = strip_ci(s, prefix) {
            return windir.join(rest);
        }
    }
    let b = s.as_bytes();
    if b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\' {
        return PathBuf::from(s);
    }
    // 相對路徑（例如 System32\drivers\x.sys）以 Windows 目錄為基準
    windir.join(s.trim_start_matches('\\'))
}

/// 目前載入核心的驅動。拿不到時回傳 None。
fn loaded_drivers(windir: &Path) -> Option<Vec<PathBuf>> {
    use std::ffi::c_void;
    use windows::Win32::System::ProcessStatus::{EnumDeviceDrivers, GetDeviceDriverFileNameW};

    let mut bases: Vec<*mut c_void> = vec![std::ptr::null_mut(); 4096];
    let mut needed = 0u32;
    let cb = (bases.len() * size_of::<*mut c_void>()) as u32;
    // SAFETY: 緩衝區大小以位元組傳入，系統只寫入 cb 範圍內
    unsafe { EnumDeviceDrivers(bases.as_mut_ptr(), cb, &mut needed) }.ok()?;
    let n = (needed as usize / size_of::<*mut c_void>()).min(bases.len());
    let mut out = Vec::new();
    let mut buf = [0u16; 1024];
    for &b in &bases[..n] {
        if b.is_null() {
            continue;
        }
        // SAFETY: b 來自 EnumDeviceDrivers，buf 長度由 slice 帶入
        let len = unsafe { GetDeviceDriverFileNameW(b, &mut buf) } as usize;
        if len == 0 {
            continue;
        }
        out.push(resolve_image_path(&String::from_utf16_lossy(&buf[..len.min(buf.len())]), "", windir));
    }
    // 權限不足時位址全是 0，視為拿不到
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_common_image_path_forms() {
        let w = Path::new(r"C:\Windows");
        assert_eq!(resolve_image_path("", "foo", w), PathBuf::from(r"C:\Windows\System32\drivers\foo.sys"));
        assert_eq!(
            resolve_image_path(r"\SystemRoot\System32\drivers\a.sys", "a", w),
            PathBuf::from(r"C:\Windows\System32\drivers\a.sys")
        );
        assert_eq!(
            resolve_image_path(r"system32\DRIVERS\b.sys", "b", w),
            PathBuf::from(r"C:\Windows\system32\DRIVERS\b.sys")
        );
        assert_eq!(resolve_image_path(r"\??\D:\x\c.sys", "c", w), PathBuf::from(r"D:\x\c.sys"));
        assert_eq!(resolve_image_path(r#""C:\p q\d.sys""#, "d", w), PathBuf::from(r"C:\p q\d.sys"));
        assert_eq!(
            resolve_image_path(r"%SystemRoot%\System32\drivers\e.sys", "e", w),
            PathBuf::from(r"C:\Windows\System32\drivers\e.sys")
        );
        // 非 ASCII 開頭不應因切在字元中間而 panic
        let _ = resolve_image_path("驅動\\f.sys", "f", w);
    }

    #[test]
    fn severity_follows_category() {
        let e = |malicious, verified| DriverEntry {
            id: "x".into(),
            name: "x.sys".into(),
            malicious,
            verified,
            sha256: vec![],
            authentihash: vec![],
        };
        let t = Target::File { path: "x.sys".into() };
        assert_eq!(feed_finding(&e(true, false), HashKind::File, &t, "").severity, Severity::Critical);
        assert_eq!(feed_finding(&e(false, true), HashKind::File, &t, "").severity, Severity::Medium);
        assert_eq!(feed_finding(&e(false, false), HashKind::File, &t, "").severity, Severity::Low);
    }
}
