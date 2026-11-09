//! Microsoft Defender 健康檢查：找出 Defender 自己不會主動提示的設定缺口。
//!
//! 只讀取，不修改任何設定。修正建議以 PowerShell 指令列出，由使用者自行決定是否執行。
//! 讀取方式是 `Get-MpComputerStatus` 與 `Get-MpPreference`；一般權限下排除清單會回傳
//! `N/A: Must be an administrator to view exclusions`，此時標記為「無法檢查」，不當作沒有問題。

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    /// 建議開啟，但可能影響相容性，由使用者評估。
    Info,
    Warn,
    Risk,
    /// 權限不足或讀不到，不能當作沒有問題。
    Unknown,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Ok => "正常",
            Status::Info => "建議",
            Status::Warn => "注意",
            Status::Risk => "風險",
            Status::Unknown => "無法檢查",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthItem {
    pub area: &'static str,
    pub status: Status,
    pub title: String,
    pub detail: String,
    /// 修正方式（需要系統管理員的 PowerShell 指令或設定位置）。
    pub fix: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct HealthReport {
    pub items: Vec<HealthItem>,
}

impl HealthReport {
    pub fn worst(&self) -> Status {
        self.items
            .iter()
            .map(|i| i.status)
            .filter(|s| *s != Status::Unknown)
            .max()
            .unwrap_or(Status::Ok)
    }
}

/// ASR 規則（GUID 依 Microsoft Learn「ASR rules reference」）。`standard` 是微軟列為標準保護的三條。
pub struct AsrRule {
    pub guid: &'static str,
    pub name: &'static str,
    pub standard: bool,
}

pub const ASR_RULES: &[AsrRule] = &[
    AsrRule { guid: "56a863a9-875e-4185-98a7-b882c64b5ce5", name: "封鎖濫用有漏洞的已簽章驅動程式", standard: true },
    AsrRule { guid: "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", name: "封鎖從 LSASS 竊取認證", standard: true },
    AsrRule { guid: "e6db77e5-3df2-4cf1-b95a-636979351e5b", name: "封鎖透過 WMI 事件訂閱常駐", standard: true },
    AsrRule { guid: "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", name: "封鎖 Adobe Reader 建立子程序", standard: false },
    AsrRule { guid: "d4f940ab-401b-4efc-aadc-ad5f3c50688a", name: "封鎖所有 Office 應用程式建立子程序", standard: false },
    AsrRule { guid: "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", name: "封鎖電子郵件與網頁郵件的可執行內容", standard: false },
    AsrRule { guid: "01443614-cd74-433a-b99e-2ecdc07bfc25", name: "封鎖不符合普及度、存在時間或信任清單的執行檔", standard: false },
    AsrRule { guid: "5beb7efe-fd9a-4556-801d-275e5ffc04cc", name: "封鎖執行可能經過混淆的指令碼", standard: false },
    AsrRule { guid: "d3e037e1-3eb8-44c8-a917-57927947596d", name: "封鎖 JavaScript／VBScript 啟動下載的可執行內容", standard: false },
    AsrRule { guid: "3b576869-a4ec-4529-8536-b80a7769e899", name: "封鎖 Office 應用程式建立可執行內容", standard: false },
    AsrRule { guid: "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", name: "封鎖 Office 應用程式將程式碼注入其他程序", standard: false },
    AsrRule { guid: "26190899-1602-49e8-8b27-eb1d0a1ce869", name: "封鎖 Office 通訊應用程式建立子程序", standard: false },
    AsrRule { guid: "d1e49aac-8f56-4280-b9ba-993a6d77406c", name: "封鎖源自 PSExec 與 WMI 命令的程序建立", standard: false },
    AsrRule { guid: "33ddedf1-c6e0-47cb-833e-de6133960387", name: "封鎖重新開機進入安全模式", standard: false },
    AsrRule { guid: "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", name: "封鎖從 USB 執行未受信任與未簽章的程序", standard: false },
    AsrRule { guid: "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", name: "封鎖使用複製或冒充的系統工具", standard: false },
    AsrRule { guid: "a8f5898e-1dc8-49a9-9878-85004b8a61e6", name: "封鎖伺服器建立 Webshell（僅 Exchange 伺服器）", standard: false },
    AsrRule { guid: "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", name: "封鎖 Office 巨集呼叫 Win32 API", standard: false },
    AsrRule { guid: "c1db55ab-c21a-4637-bb3f-a12568109d35", name: "使用勒索軟體進階防護", standard: false },
];

// ErrorActionPreference=Stop：Defender 模組不存在或被第三方防毒取代時讓 PowerShell 以非 0 結束，
// 不要輸出 {status:null,pref:null} 被當成「沒有排除項目」這類假的正常結果
const QUERY: &str = "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;\
$s=Get-MpComputerStatus|Select-Object AMServiceEnabled,RealTimeProtectionEnabled,BehaviorMonitorEnabled,IoavProtectionEnabled,IsTamperProtected,AMRunningMode,AntivirusSignatureAge;\
$p=Get-MpPreference|Select-Object ExclusionPath,ExclusionProcess,ExclusionExtension,AttackSurfaceReductionRules_Ids,AttackSurfaceReductionRules_Actions,PUAProtection,EnableNetworkProtection,EnableControlledFolderAccess,MAPSReporting;\
[pscustomobject]@{status=$s;pref=$p}|ConvertTo-Json -Depth 4 -Compress";

/// 呼叫 PowerShell 讀取 Defender 狀態，回傳原始 JSON。
pub fn query() -> Result<Value> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    // 用完整路徑，避免 PATH 中被放了同名的 powershell.exe
    let windir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
    let ps = format!(r"{windir}\System32\WindowsPowerShell\v1.0\powershell.exe");
    let out = std::process::Command::new(ps)
        .args(["-NoProfile", "-NonInteractive", "-Command", QUERY])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .context("執行 PowerShell")?;
    if !out.status.success() {
        bail!("PowerShell 回傳錯誤：{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    serde_json::from_str(text.trim().trim_start_matches('\u{feff}')).context("解析 Defender 狀態 JSON")
}

pub fn check() -> HealthReport {
    let mut report = match query() {
        Ok(v) => evaluate(&v),
        Err(e) => HealthReport {
            items: vec![HealthItem {
                area: "Defender",
                status: Status::Unknown,
                title: "無法讀取 Defender 狀態".into(),
                detail: format!("{e:#}。可能是 Defender 已被移除、停用，或被其他防毒取代"),
                fix: None,
            }],
        },
    };
    let (blocklist, hvci) = read_kernel_settings();
    report.items.extend(evaluate_kernel(blocklist, hvci));
    report.items.sort_by_key(|i| std::cmp::Reverse(i.status));
    report
}

/// 讀登錄檔：有漏洞驅動封鎖清單開關（Windows 安全性「核心隔離」頁的切換）與記憶體完整性（HVCI）。
/// 一般權限即可讀取。
fn read_kernel_settings() -> (Option<u32>, Option<u32>) {
    use winreg::RegKey;
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let dword = |key: &str, name: &str| {
        hklm.open_subkey_with_flags(key, KEY_READ).ok().and_then(|k| k.get_value::<u32, _>(name).ok())
    };
    (
        dword(r"SYSTEM\CurrentControlSet\Control\CI\Config", "VulnerableDriverBlocklistEnable"),
        dword(r"SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity", "Enabled"),
    )
}

/// 微軟文件：Windows 11 2022 更新起封鎖清單預設開啟；HVCI 開啟時也會強制套用封鎖清單。
/// 封鎖清單一季更新一次，且為相容性會保留部分驅動不封鎖，所以 Aegis 另外用 LOLDrivers 掃驅動。
pub fn evaluate_kernel(blocklist: Option<u32>, hvci: Option<u32>) -> Vec<HealthItem> {
    const UI: &str = "Windows 安全性 → 裝置安全性 → 核心隔離詳細資料";
    let hvci_on = hvci == Some(1);
    let mut items = Vec::new();
    items.push(match (blocklist, hvci_on) {
        (Some(0), false) => HealthItem {
            area: "核心防護",
            status: Status::Warn,
            title: "Microsoft 有漏洞的驅動程式封鎖清單已關閉".into(),
            detail: "攻擊者可載入已知有漏洞的合法驅動，藉此關閉防毒（BYOVD）".into(),
            fix: Some(format!("{UI} → 開啟「Microsoft 有漏洞的驅動程式封鎖清單」")),
        },
        (Some(0), true) => HealthItem {
            area: "核心防護",
            status: Status::Ok,
            title: "有漏洞驅動封鎖清單開關關閉，但記憶體完整性開啟時仍會強制套用".into(),
            detail: String::new(),
            fix: None,
        },
        (Some(_), _) => HealthItem {
            area: "核心防護",
            status: Status::Ok,
            title: "有漏洞驅動封鎖清單已開啟".into(),
            detail: "微軟清單一季更新一次，Aegis 掃描時另以 LOLDrivers 比對已安裝的驅動".into(),
            fix: None,
        },
        (None, true) => HealthItem {
            area: "核心防護",
            status: Status::Ok,
            title: "有漏洞驅動封鎖清單：未設定，記憶體完整性開啟時會強制套用".into(),
            detail: "微軟清單一季更新一次，Aegis 掃描時另以 LOLDrivers 比對已安裝的驅動".into(),
            fix: None,
        },
        // 未設定時的預設值依版本而定：Windows 11 22H2 起預設開啟，Windows 10 與更早的 11 預設關閉
        (None, false) => HealthItem {
            area: "核心防護",
            status: Status::Info,
            title: "有漏洞驅動封鎖清單：未設定（Windows 11 22H2 起預設開啟，更舊的版本預設關閉）".into(),
            detail: "在 Windows 安全性確認開關狀態；Aegis 掃描時另以 LOLDrivers 比對已安裝的驅動".into(),
            fix: Some(format!("{UI} → 確認「Microsoft 有漏洞的驅動程式封鎖清單」為開啟")),
        },
    });
    items.push(if hvci_on {
        HealthItem {
            area: "核心防護",
            status: Status::Ok,
            title: "記憶體完整性（HVCI）已設定開啟".into(),
            detail: "設定變更需重新開機才生效".into(),
            fix: None,
        }
    } else {
        HealthItem {
            area: "核心防護",
            status: Status::Info,
            title: "記憶體完整性（HVCI）未開啟".into(),
            detail: "開啟後核心程式碼須通過驗證才能執行，並強制套用驅動封鎖清單；舊版超頻、硬體監控、反作弊等驅動可能不相容而無法載入".into(),
            fix: Some(format!("{UI} → 開啟「記憶體完整性」，依提示處理不相容的驅動後重新開機")),
        }
    });
    items
}

/// PowerShell 的 ConvertTo-Json 在只有一個元素時可能輸出純量，統一轉成陣列。
fn list(v: &Value) -> Vec<Value> {
    match v {
        Value::Null => Vec::new(),
        Value::Array(a) => a.clone(),
        other => vec![other.clone()],
    }
}

fn strings(v: &Value) -> Vec<String> {
    list(v).into_iter().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

const ADMIN_NA: &str = "N/A: Must be an administrator";

pub fn evaluate(v: &Value) -> HealthReport {
    let st = &v["status"];
    let pf = &v["pref"];
    let mut items = Vec::new();
    let mut push = |area, status, title: &str, detail: String, fix: Option<String>| {
        items.push(HealthItem { area, status, title: title.into(), detail, fix });
    };

    // 引擎與即時防護
    if st["AMServiceEnabled"] == Value::Bool(false) {
        push("引擎", Status::Risk, "Defender 防毒服務沒有啟用", String::new(), None);
    }
    match st["AMRunningMode"].as_str() {
        Some("Normal") => push("引擎", Status::Ok, "Defender 以主要防毒身分執行", String::new(), None),
        Some(mode) => push(
            "引擎",
            Status::Warn,
            "Defender 不是主要防毒",
            format!("執行模式：{mode}。若已安裝其他防毒，屬正常；否則可能被惡意程式關閉"),
            None,
        ),
        None => {}
    }
    for (key, name, fix) in [
        ("RealTimeProtectionEnabled", "即時防護", "Set-MpPreference -DisableRealtimeMonitoring $false"),
        ("BehaviorMonitorEnabled", "行為監控", "Set-MpPreference -DisableBehaviorMonitoring $false"),
        ("IoavProtectionEnabled", "下載檔案與附件掃描", "Set-MpPreference -DisableIOAVProtection $false"),
    ] {
        match st[key].as_bool() {
            Some(true) => push("即時防護", Status::Ok, &format!("{name}已開啟"), String::new(), None),
            Some(false) => push(
                "即時防護",
                Status::Risk,
                &format!("{name}被關閉"),
                "惡意程式常在落地前先關掉這項。若不是自己關的，請視為已遭入侵".into(),
                Some(fix.into()),
            ),
            None => {}
        }
    }
    match st["IsTamperProtected"].as_bool() {
        Some(true) => push("自我保護", Status::Ok, "竄改防護已開啟", String::new(), None),
        Some(false) => push(
            "自我保護",
            Status::Risk,
            "竄改防護被關閉",
            "沒有竄改防護時，取得系統管理員權限的惡意程式可以直接關掉 Defender、加入排除清單".into(),
            Some("Windows 安全性 → 病毒與威脅防護 → 管理設定 → 竄改防護（只能從介面開啟）".into()),
        ),
        None => {}
    }
    if let Some(age) = st["AntivirusSignatureAge"].as_u64() {
        let status = match age {
            0..=2 => Status::Ok,
            3..=7 => Status::Warn,
            _ => Status::Risk,
        };
        push(
            "特徵碼",
            status,
            &format!("病毒定義檔 {age} 天前更新"),
            if age > 2 { "定義檔太舊。若無法更新，可能是網路或更新服務被阻擋".into() } else { String::new() },
            (age > 2).then(|| "Update-MpSignature".into()),
        );
    }

    // 排除清單
    let excl: Vec<(&str, Vec<String>)> = [
        ("路徑", &pf["ExclusionPath"]),
        ("程序", &pf["ExclusionProcess"]),
        ("副檔名", &pf["ExclusionExtension"]),
    ]
    .into_iter()
    .map(|(k, v)| (k, strings(v)))
    .collect();
    if excl.iter().any(|(_, l)| l.iter().any(|s| s.starts_with(ADMIN_NA))) {
        push(
            "排除清單",
            Status::Unknown,
            "排除清單需要系統管理員權限才能查看",
            "惡意程式常把自己加進排除清單。請用「以系統管理員身分執行」重新檢查".into(),
            None,
        );
    } else {
        let mut any = false;
        for (kind, entries) in &excl {
            for e in entries {
                any = true;
                let (status, why) = judge_exclusion(kind, e);
                push("排除清單", status, &format!("排除{kind}：{e}"), why, Some(format!(
                    "確認不是自己加的就移除：Remove-MpPreference -Exclusion{} '{e}'",
                    match *kind { "路徑" => "Path", "程序" => "Process", _ => "Extension" }
                )));
            }
        }
        if !any {
            push("排除清單", Status::Ok, "沒有任何排除項目", String::new(), None);
        }
    }

    // ASR 規則
    let ids: Vec<String> = strings(&pf["AttackSurfaceReductionRules_Ids"]).iter().map(|s| s.to_lowercase()).collect();
    let actions: Vec<u64> = list(&pf["AttackSurfaceReductionRules_Actions"]).iter().filter_map(Value::as_u64).collect();
    let state = |guid: &str| ids.iter().position(|i| i == guid).and_then(|i| actions.get(i).copied());
    let mut not_set_standard = Vec::new();
    let mut other_off = 0;
    for r in ASR_RULES {
        match state(r.guid) {
            Some(1) => push("ASR 規則", Status::Ok, &format!("{}：封鎖", r.name), String::new(), None),
            Some(6) => push("ASR 規則", Status::Ok, &format!("{}：警告", r.name), String::new(), None),
            Some(2) => push("ASR 規則", Status::Info, &format!("{}：只稽核", r.name), "只記錄不攔截".into(), None),
            Some(0) if r.standard => push(
                "ASR 規則",
                Status::Warn,
                &format!("{}：已明確停用", r.name),
                "這是微軟列為標準保護的規則".into(),
                Some(asr_fix(r.guid)),
            ),
            _ if r.standard => not_set_standard.push(r),
            _ => other_off += 1,
        }
    }
    for r in not_set_standard {
        push(
            "ASR 規則",
            Status::Warn,
            &format!("{}：未設定", r.name),
            "微軟列為標準保護規則，誤判少。未設定時依系統預設，可能沒有生效".into(),
            Some(asr_fix(r.guid)),
        );
    }
    if other_off > 0 {
        push(
            "ASR 規則",
            Status::Info,
            &format!("另有 {other_off} 條 ASR 規則未啟用"),
            "可能影響 Office 巨集、遠端管理工具等，建議先用稽核模式觀察一週再決定".into(),
            Some("Add-MpPreference -AttackSurfaceReductionRules_Ids <GUID> -AttackSurfaceReductionRules_Actions AuditMode".into()),
        );
    }

    // 其他防護
    match pf["PUAProtection"].as_u64() {
        Some(1) => push("其他防護", Status::Ok, "封鎖潛在不需要的應用程式（PUA）已開啟", String::new(), None),
        Some(2) => push("其他防護", Status::Info, "PUA 防護只稽核不封鎖", String::new(), Some("Set-MpPreference -PUAProtection Enabled".into())),
        Some(_) => push("其他防護", Status::Warn, "PUA 防護已關閉", "廣告軟體、捆綁安裝程式不會被擋".into(), Some("Set-MpPreference -PUAProtection Enabled".into())),
        None => {}
    }
    if pf["EnableNetworkProtection"].as_u64() == Some(0) {
        push(
            "其他防護",
            Status::Info,
            "網路保護未開啟",
            "開啟後會阻擋所有程式（不只 Edge）連到已知惡意網域".into(),
            Some("Set-MpPreference -EnableNetworkProtection AuditMode（確認沒問題再改 Enabled）".into()),
        );
    }
    if pf["EnableControlledFolderAccess"].as_u64() == Some(0) {
        push(
            "其他防護",
            Status::Info,
            "受控資料夾存取（防勒索）未開啟",
            "可防止未受信任的程式加密文件、圖片資料夾，但遊戲存檔、部分軟體寫入會被擋，需要逐一允許".into(),
            Some("Set-MpPreference -EnableControlledFolderAccess AuditMode".into()),
        );
    }
    if pf["MAPSReporting"].as_u64() == Some(0) {
        push(
            "其他防護",
            Status::Warn,
            "雲端防護已關閉",
            "多條 ASR 規則與新威脅偵測依賴雲端防護".into(),
            Some("Set-MpPreference -MAPSReporting Advanced".into()),
        );
    }

    items.sort_by_key(|i| std::cmp::Reverse(i.status));
    HealthReport { items }
}

fn asr_fix(guid: &str) -> String {
    format!("Add-MpPreference -AttackSurfaceReductionRules_Ids {guid} -AttackSurfaceReductionRules_Actions Enabled")
}

/// 判斷一筆排除項目的風險。範圍越大、越落在惡意程式常用的位置，風險越高。
fn judge_exclusion(kind: &str, e: &str) -> (Status, String) {
    let l = e.to_lowercase();
    match kind {
        "副檔名" => {
            let ext = l.trim_start_matches(['*', '.']);
            if ["exe", "dll", "ps1", "bat", "cmd", "vbs", "js", "wsf", "hta", "scr", "msi", "lnk", "sys"].contains(&ext) {
                (Status::Risk, "排除了可執行檔或腳本副檔名，等於這類檔案全部不掃".into())
            } else {
                (Status::Warn, "確認這個排除是你自己加的".into())
            }
        }
        "程序" => {
            let name = l.rsplit('\\').next().unwrap_or(&l);
            if ["powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe"]
                .contains(&name)
            {
                (Status::Risk, "排除了系統腳本或常被濫用的程式，這些程式讀寫的檔案都不會被掃".into())
            } else {
                (Status::Warn, "這個程式讀寫的檔案不會被掃，確認是你自己加的".into())
            }
        }
        _ => {
            let is_drive_root = l.len() <= 3 && l.chars().nth(1) == Some(':');
            if is_drive_root {
                (Status::Risk, "排除了整個磁碟".into())
            } else if ["\\appdata\\", "\\temp\\", "\\users\\public", "\\downloads", "\\programdata\\"]
                .iter()
                .any(|p| l.contains(p) || l.ends_with(p.trim_end_matches('\\')))
            {
                (Status::Risk, "排除了惡意程式常落地的位置。竊密木馬常用這招讓自己不被掃".into())
            } else {
                (Status::Warn, "確認這個排除是你自己加的（Aegis 掃描時不受排除清單影響）".into())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一般權限下實際取得的輸出（格式與欄位名稱以此為準）。
    const NON_ADMIN: &str = r#"{"status":{"AMServiceEnabled":true,"RealTimeProtectionEnabled":true,"BehaviorMonitorEnabled":true,"IsTamperProtected":true,"AMRunningMode":"Normal","AntivirusSignatureAge":0},
      "pref":{"ExclusionPath":["N/A: Must be an administrator to view exclusions"],"ExclusionProcess":["N/A: Must be an administrator to view exclusions"],"ExclusionExtension":["N/A: Must be an administrator to view exclusions"],
      "AttackSurfaceReductionRules_Ids":null,"AttackSurfaceReductionRules_Actions":null,"PUAProtection":1,"EnableNetworkProtection":0,"EnableControlledFolderAccess":0}}"#;

    fn find<'a>(r: &'a HealthReport, needle: &str) -> &'a HealthItem {
        r.items.iter().find(|i| i.title.contains(needle)).unwrap_or_else(|| panic!("找不到：{needle}"))
    }

    #[test]
    fn non_admin_output() {
        let r = evaluate(&serde_json::from_str(NON_ADMIN).unwrap());
        assert_eq!(find(&r, "排除清單需要").status, Status::Unknown, "讀不到排除清單不能當作沒問題");
        assert_eq!(find(&r, "即時防護已開啟").status, Status::Ok);
        assert_eq!(find(&r, "竄改防護已開啟").status, Status::Ok);
        assert_eq!(find(&r, "LSASS").status, Status::Warn, "標準 ASR 規則未設定要提示");
        assert_eq!(find(&r, "另有 16 條").status, Status::Info);
        assert_eq!(r.worst(), Status::Warn);
    }

    #[test]
    fn detects_tampering_signs() {
        let v = serde_json::json!({
            "status": {"RealTimeProtectionEnabled": false, "IsTamperProtected": false, "AntivirusSignatureAge": 20},
            "pref": {
                // 只有一個元素時 PowerShell 可能輸出純量
                "ExclusionPath": "C:\\Users\\x\\AppData\\Roaming\\Microsoft",
                "ExclusionProcess": ["powershell.exe"],
                "ExclusionExtension": ["png"],
                "AttackSurfaceReductionRules_Ids": ["56A863A9-875E-4185-98A7-B882C64B5CE5"],
                "AttackSurfaceReductionRules_Actions": [1]
            }
        });
        let r = evaluate(&v);
        assert_eq!(find(&r, "即時防護被關閉").status, Status::Risk);
        assert_eq!(find(&r, "竄改防護被關閉").status, Status::Risk);
        assert_eq!(find(&r, "20 天前").status, Status::Risk);
        assert_eq!(find(&r, "AppData").status, Status::Risk);
        assert_eq!(find(&r, "powershell.exe").status, Status::Risk);
        assert_eq!(find(&r, "排除副檔名：png").status, Status::Warn);
        assert_eq!(find(&r, "有漏洞的已簽章驅動程式：封鎖").status, Status::Ok, "GUID 大小寫不同也要對得上");
        assert_eq!(r.worst(), Status::Risk);
    }

    #[test]
    fn kernel_settings() {
        let r = |b, h| HealthReport { items: evaluate_kernel(b, h) };
        // 本機實測值：封鎖清單 1、HVCI 0
        let this_pc = r(Some(1), Some(0));
        assert_eq!(find(&this_pc, "封鎖清單已開啟").status, Status::Ok);
        assert_eq!(find(&this_pc, "HVCI）未開啟").status, Status::Info);
        assert_eq!(find(&r(Some(0), Some(0)), "封鎖清單已關閉").status, Status::Warn);
        assert_eq!(find(&r(Some(0), Some(1)), "仍會強制套用").status, Status::Ok);
        // 未設定的預設值依 Windows 版本而定，沒有 HVCI 撐腰時只能提示使用者確認
        assert_eq!(find(&r(None, None), "預設開啟").status, Status::Info);
        assert_eq!(find(&r(None, Some(1)), "強制套用").status, Status::Ok);
    }

    #[test]
    fn asr_guids_are_unique_and_lowercase() {
        let mut g: Vec<&str> = ASR_RULES.iter().map(|r| r.guid).collect();
        assert!(g.iter().all(|x| *x == x.to_lowercase()));
        g.sort();
        g.dedup();
        assert_eq!(g.len(), ASR_RULES.len());
        assert_eq!(ASR_RULES.iter().filter(|r| r.standard).count(), 3);
    }
}
