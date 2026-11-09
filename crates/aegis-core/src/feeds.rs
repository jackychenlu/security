//! 外部威脅情資：下載、精簡存檔、載入。
//!
//! 目前只有 LOLDrivers（Apache-2.0）：有漏洞與惡意驅動的檔案 SHA-256 與 Authenticode SHA-256。
//! 原始 JSON 約 36 MB，存檔只留比對需要的欄位。

use crate::env::ScanEnv;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const LOLDRIVERS_URL: &str = "https://www.loldrivers.io/api/drivers.json";
/// 超過這個時間就在掃描前重新下載。
pub const MAX_FEED_AGE: Duration = Duration::from_secs(24 * 3600);
/// 正常資料有數百筆，太少代表下載內容不對，不覆蓋舊檔。
const MIN_ENTRIES: usize = 100;
const MAX_DOWNLOAD: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriverEntry {
    pub id: String,
    pub name: String,
    pub malicious: bool,
    /// LOLDrivers 是否已驗證這筆資料。
    pub verified: bool,
    pub sha256: Vec<String>,
    pub authentihash: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct FeedFile {
    source: String,
    fetched_unix: u64,
    entries: Vec<DriverEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashKind {
    File,
    Authenticode,
}

impl HashKind {
    pub fn label(self) -> &'static str {
        match self {
            HashKind::File => "檔案 SHA-256",
            HashKind::Authenticode => "Authenticode SHA-256",
        }
    }
}

#[derive(Debug)]
pub struct DriverFeed {
    pub entries: Vec<DriverEntry>,
    pub fetched_unix: u64,
    by_sha256: HashMap<String, usize>,
    by_auth: HashMap<String, usize>,
}

impl DriverFeed {
    pub fn from_entries(entries: Vec<DriverEntry>, fetched_unix: u64) -> Self {
        // 同一個雜湊出現在多筆條目時留嚴重度最高的（惡意 > 已驗證有漏洞 > 未驗證），不讓後面的條目蓋掉惡意判定
        let rank = |e: &DriverEntry| (e.malicious, e.verified);
        let mut by_sha256: HashMap<String, usize> = HashMap::new();
        let mut by_auth: HashMap<String, usize> = HashMap::new();
        for (i, e) in entries.iter().enumerate() {
            for (map, hashes) in [(&mut by_sha256, &e.sha256), (&mut by_auth, &e.authentihash)] {
                for h in hashes {
                    let slot = map.entry(h.clone()).or_insert(i);
                    if rank(e) > rank(&entries[*slot]) {
                        *slot = i;
                    }
                }
            }
        }
        Self { entries, fetched_unix, by_sha256, by_auth }
    }

    /// 雜湊需為小寫十六進位。檔案雜湊優先。
    pub fn lookup(&self, sha256: &str, authentihash: Option<&str>) -> Option<(&DriverEntry, HashKind)> {
        if let Some(&i) = self.by_sha256.get(sha256) {
            return Some((&self.entries[i], HashKind::File));
        }
        let i = *self.by_auth.get(authentihash?)?;
        Some((&self.entries[i], HashKind::Authenticode))
    }

    pub fn hash_count(&self) -> usize {
        self.by_sha256.len() + self.by_auth.len()
    }
}

pub fn loldrivers_path(env: &ScanEnv) -> PathBuf {
    env.feeds_dir.join("loldrivers.json")
}

/// 讀取本機存檔；沒有或壞掉時回傳 None。
pub fn load_drivers(env: &ScanEnv) -> Option<DriverFeed> {
    let text = fs::read(loldrivers_path(env)).ok()?;
    let f: FeedFile = serde_json::from_slice(&text).ok()?;
    Some(DriverFeed::from_entries(f.entries, f.fetched_unix))
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateSummary {
    pub drivers: usize,
    pub malicious: usize,
    pub hashes: usize,
}

/// 解析 LOLDrivers API 的 drivers.json。只取 Category、Verified 與樣本雜湊；
/// 依官方說明，封鎖只依檔案與 Authenticode 雜湊，Tags 只供搜尋。
pub fn parse_loldrivers(raw: &[u8]) -> Result<Vec<DriverEntry>> {
    let v: Value = serde_json::from_slice(raw).context("LOLDrivers 資料不是有效 JSON")?;
    let list = v.as_array().context("LOLDrivers 資料格式不符：預期是陣列")?;
    let hex64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());
    let mut out = Vec::with_capacity(list.len());
    for d in list {
        let mut sha256 = Vec::new();
        let mut authentihash = Vec::new();
        let mut sample_name = None;
        for s in d.get("KnownVulnerableSamples").and_then(Value::as_array).into_iter().flatten() {
            if let Some(h) = s.get("SHA256").and_then(Value::as_str).filter(|h| hex64(h)) {
                sha256.push(h.to_ascii_lowercase());
            }
            if let Some(h) =
                s.get("Authentihash").and_then(|a| a.get("SHA256")).and_then(Value::as_str).filter(|h| hex64(h))
            {
                authentihash.push(h.to_ascii_lowercase());
            }
            if sample_name.is_none() {
                sample_name = ["Filename", "OriginalFilename"]
                    .iter()
                    .find_map(|k| s.get(*k).and_then(Value::as_str).filter(|n| !n.is_empty()))
                    .map(str::to_string);
            }
        }
        if sha256.is_empty() && authentihash.is_empty() {
            continue;
        }
        let id = d.get("Id").and_then(Value::as_str).unwrap_or_default().to_string();
        let tag = d
            .get("Tags")
            .and_then(Value::as_array)
            .and_then(|t| t.first())
            .and_then(Value::as_str)
            .map(str::to_string);
        let name = sample_name.or(tag).unwrap_or_else(|| id.clone());
        let category = d.get("Category").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
        let verified = match d.get("Verified") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
            _ => false,
        };
        out.push(DriverEntry { id, name, malicious: category == "malicious", verified, sha256, authentihash });
    }
    Ok(out)
}

/// 下載最新 LOLDrivers 並覆寫本機存檔。
pub fn update_drivers(env: &ScanEnv) -> Result<UpdateSummary> {
    // 預設 agent 沒有逾時：captive portal、卡住的 TLS 會讓掃描永遠停在「更新威脅情資」，而這段不檢查取消
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_connect(Some(std::time::Duration::from_secs(15)))
        .timeout_global(Some(std::time::Duration::from_secs(180)))
        .build()
        .into();
    let mut resp = agent.get(LOLDRIVERS_URL).call().with_context(|| format!("下載 {LOLDRIVERS_URL}"))?;
    let raw = resp
        .body_mut()
        .with_config()
        .limit(MAX_DOWNLOAD)
        .read_to_vec()
        .context("讀取 LOLDrivers 回應")?;
    let entries = parse_loldrivers(&raw)?;
    if entries.len() < MIN_ENTRIES {
        bail!("LOLDrivers 只解析出 {} 筆，資料可能不完整，保留舊檔", entries.len());
    }
    let feed = DriverFeed::from_entries(entries, now_unix());
    let summary = UpdateSummary {
        drivers: feed.entries.len(),
        malicious: feed.entries.iter().filter(|e| e.malicious).count(),
        hashes: feed.hash_count(),
    };
    let file = FeedFile { source: LOLDRIVERS_URL.into(), fetched_unix: feed.fetched_unix, entries: feed.entries };
    write_atomic(&loldrivers_path(env), &serde_json::to_vec(&file)?)?;
    Ok(summary)
}

/// 存檔不存在或超過 `max_age` 才下載。回傳 None 代表不需要更新。
pub fn refresh_drivers_if_stale(env: &ScanEnv, max_age: Duration) -> Option<Result<UpdateSummary>> {
    let fresh = fs::metadata(loldrivers_path(env))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| SystemTime::now().duration_since(t).ok())
        .is_some_and(|age| age < max_age);
    (!fresh).then(|| update_drivers(env))
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    fs::create_dir_all(path.parent().context("存檔路徑無效")?)?;
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data).with_context(|| format!("寫入 {}", tmp.display()))?;
    fs::rename(&tmp, path).with_context(|| format!("取代 {}", path.display()))?;
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_hash_keeps_most_severe_entry() {
        let entry = |id: &str, malicious, verified| DriverEntry {
            id: id.into(),
            name: id.into(),
            malicious,
            verified,
            sha256: vec!["aa".into()],
            authentihash: vec!["bb".into()],
        };
        // 惡意條目在前、之後的有漏洞與未驗證條目共用同一雜湊，不能把惡意判定蓋掉
        let feed = DriverFeed::from_entries(
            vec![entry("unverified", false, false), entry("evil", true, true), entry("vuln", false, true)],
            0,
        );
        assert_eq!(feed.lookup("aa", None).map(|(e, _)| e.id.as_str()), Some("evil"));
        assert_eq!(feed.lookup("zz", Some("bb")).map(|(e, _)| e.id.as_str()), Some("evil"));
    }

    const SAMPLE: &str = r#"[
      {"Id":"a1","Category":"vulnerable driver","Verified":"TRUE","Tags":["rtcore64.sys"],
       "KnownVulnerableSamples":[{"SHA256":"01BA4719C80B6FE911B091A7C05124B64EEECE964E09C058EF8F9805DACA546B",
         "Authentihash":{"SHA256":"2222222222222222222222222222222222222222222222222222222222222222"},
         "Filename":"RTCore64.sys"}]},
      {"Id":"m1","Category":"malicious","Verified":"FALSE","Tags":[],
       "KnownVulnerableSamples":[{"SHA256":"","Authentihash":{"SHA256":"3333333333333333333333333333333333333333333333333333333333333333"}}]},
      {"Id":"empty","Category":"malicious","KnownVulnerableSamples":[{"SHA256":"not-a-hash"}]}
    ]"#;

    #[test]
    fn parses_hashes_and_categories() {
        let e = parse_loldrivers(SAMPLE.as_bytes()).unwrap();
        assert_eq!(e.len(), 2, "沒有有效雜湊的項目應略過");
        assert_eq!(e[0].name, "RTCore64.sys");
        assert!(!e[0].malicious && e[0].verified);
        assert_eq!(e[0].sha256[0], "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b");
        assert!(e[1].malicious && !e[1].verified);
        assert!(e[1].sha256.is_empty());
    }

    #[test]
    fn lookup_prefers_file_hash_then_authentihash() {
        let feed = DriverFeed::from_entries(parse_loldrivers(SAMPLE.as_bytes()).unwrap(), 0);
        let (e, k) = feed
            .lookup("01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b", None)
            .unwrap();
        assert_eq!((e.id.as_str(), k), ("a1", HashKind::File));
        let three = "3".repeat(64);
        let (e, k) = feed.lookup(&"0".repeat(64), Some(&three)).unwrap();
        assert_eq!((e.id.as_str(), k), ("m1", HashKind::Authenticode));
        assert!(feed.lookup(&"0".repeat(64), Some(&"0".repeat(64))).is_none());
    }
}
