//! 增量掃描快取：記住「掃過且乾淨」的檔案，下次大小與修改時間都沒變就跳過。
//!
//! 失效條件：
//! - 規則指紋改變（任何 YARA、IOC、允許清單檔案內容變動，或掃描邏輯版本更新）→ 整份作廢。
//! - 快取超過 `MAX_AGE` → 整份作廢，強制定期全掃。這是對 timestomp 的補強：
//!   惡意程式可以把替換後的檔案改回原本的大小與時間，單靠 (大小, 時間) 擋不住。
//! - 有命中或讀取失敗的檔案從不寫入快取，每次都重掃。

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

/// 掃描邏輯有實質改變（新規則類型、判定方式改變）時手動加一，讓舊快取失效。
pub const SCAN_LOGIC_VERSION: u32 = 2;
const MAX_AGE_SECS: u64 = 7 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileKey {
    pub size: u64,
    /// 修改時間（Unix 奈秒）。
    pub mtime_ns: u64,
}

impl FileKey {
    pub fn from_metadata(m: &fs::Metadata) -> Option<Self> {
        let mtime_ns = m.modified().ok()?.duration_since(UNIX_EPOCH).ok()?.as_nanos() as u64;
        Some(Self { size: m.len(), mtime_ns })
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ScanCache {
    fingerprint: String,
    created_unix: u64,
    /// 路徑識別碼（小寫路徑的雜湊）→ 掃描當時的鍵。存雜湊不存完整路徑，快取檔小很多。
    entries: HashMap<u64, FileKey>,
}

/// 小寫路徑的 64 位元識別碼。碰撞時還要大小與修改時間同時相符才會誤判為乾淨，機率可忽略。
pub fn path_id(path_lower: &str) -> u64 {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(path_lower.as_bytes());
    u64::from_le_bytes(d[..8].try_into().expect("SHA-256 至少 8 位元組"))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl ScanCache {
    pub fn empty(fingerprint: &str) -> Self {
        Self { fingerprint: fingerprint.to_string(), created_unix: now(), entries: HashMap::new() }
    }

    /// 讀取快取；檔案不存在、損毀、指紋不符或過期時回傳空快取。
    pub fn load(path: &Path, fingerprint: &str) -> Self {
        let loaded = fs::read(path).ok().and_then(|b| postcard::from_bytes::<ScanCache>(&b).ok());
        match loaded {
            Some(c) if c.fingerprint == fingerprint && now().saturating_sub(c.created_unix) < MAX_AGE_SECS => c,
            _ => Self::empty(fingerprint),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn is_clean(&self, id: u64, key: FileKey) -> bool {
        self.entries.get(&id) == Some(&key)
    }

    /// 以這次掃描的乾淨檔案建立新快取，沿用舊快取的建立時間（到期就整份重來）。
    pub fn rebuilt(&self, clean: impl IntoIterator<Item = (u64, FileKey)>) -> Self {
        Self {
            fingerprint: self.fingerprint.clone(),
            created_unix: if self.entries.is_empty() { now() } else { self.created_unix },
            entries: clean.into_iter().collect(),
        }
    }

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        // 先寫暫存檔再改名，避免中途中斷留下損毀的快取
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, postcard::to_stdvec(self)?)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_invalidation() {
        let dir = std::env::temp_dir().join(format!("aegis-cache-{}", std::process::id()));
        let p = dir.join("c.bin");
        let k = FileKey { size: 10, mtime_ns: 99 };
        let a = path_id("c:\\a");
        assert_ne!(a, path_id("c:\\b"));
        let c = ScanCache::empty("fp1").rebuilt([(a, k)]);
        c.save(&p).unwrap();

        let same = ScanCache::load(&p, "fp1");
        assert!(same.is_clean(a, k));
        assert!(!same.is_clean(path_id("c:\\b"), k), "沒掃過的路徑要掃");
        assert!(!same.is_clean(a, FileKey { size: 11, mtime_ns: 99 }), "大小變了要重掃");
        assert!(!same.is_clean(a, FileKey { size: 10, mtime_ns: 100 }), "時間變了要重掃");
        assert!(ScanCache::load(&p, "fp2").is_empty(), "規則改變要整份作廢");
        fs::remove_dir_all(&dir).unwrap();
    }
}
