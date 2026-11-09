//! 掃描時用到的系統路徑。抽成結構是為了讓測試能指向暫存目錄。

use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct ScanEnv {
    pub local_appdata: PathBuf,
    pub appdata: PathBuf,
    pub temp: PathBuf,
    pub program_data: PathBuf,
    pub public: PathBuf,
    pub user_profile: PathBuf,
    pub system32: PathBuf,
    /// 隔離區，掃描時一律略過。
    pub quarantine_root: PathBuf,
    /// 增量掃描快取檔。
    pub cache_path: PathBuf,
    /// 外部威脅情資（LOLDrivers 等）存放目錄。
    pub feeds_dir: PathBuf,
}

/// 讀環境變數並轉成長檔名：%TEMP% 常是 8.3 短檔名，跟走訪得到的長檔名比對不起來。
fn var(name: &str, fallback: &str) -> PathBuf {
    long_path(&std::env::var_os(name).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback)))
}

impl ScanEnv {
    pub fn from_system() -> Self {
        let local_appdata = var("LOCALAPPDATA", r"C:\Users\Default\AppData\Local");
        let windir = var("WINDIR", r"C:\Windows");
        Self {
            appdata: var("APPDATA", r"C:\Users\Default\AppData\Roaming"),
            temp: var("TEMP", &local_appdata.join("Temp").to_string_lossy()),
            program_data: var("ProgramData", r"C:\ProgramData"),
            public: var("PUBLIC", r"C:\Users\Public"),
            user_profile: var("USERPROFILE", r"C:\Users\Default"),
            system32: windir.join("System32"),
            quarantine_root: local_appdata.join("Aegis").join("Quarantine"),
            cache_path: local_appdata.join("Aegis").join("scan-cache.bin"),
            feeds_dir: local_appdata.join("Aegis").join("feeds"),
            local_appdata,
        }
    }

    /// 預設掃描範圍：使用者可寫入、惡意程式常落地的位置。
    pub fn default_roots(&self) -> Vec<PathBuf> {
        let candidates = vec![
            self.temp.clone(),
            self.local_appdata.clone(),
            self.appdata.clone(),
            self.user_profile.join("Downloads"),
            self.user_profile.join("Desktop"),
            self.program_data.clone(),
            self.public.clone(),
        ];
        dedupe_nested(candidates)
    }

    /// 展開 `%LOCALAPPDATA%` 這類環境變數；未知變數保持原樣。
    pub fn expand(&self, s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut rest = s;
        while let Some(start) = rest.find('%') {
            out.push_str(&rest[..start]);
            let after = &rest[start + 1..];
            match after.find('%') {
                Some(end) => {
                    let name = &after[..end];
                    match self.lookup(name) {
                        Some(v) => out.push_str(&v),
                        None => {
                            out.push('%');
                            out.push_str(name);
                            out.push('%');
                        }
                    }
                    rest = &after[end + 1..];
                }
                None => {
                    out.push_str(&rest[start..]);
                    rest = "";
                }
            }
        }
        out.push_str(rest);
        out
    }

    fn lookup(&self, name: &str) -> Option<String> {
        let p = match name.to_ascii_uppercase().as_str() {
            "LOCALAPPDATA" => &self.local_appdata,
            "APPDATA" => &self.appdata,
            "TEMP" | "TMP" => &self.temp,
            "PROGRAMDATA" => &self.program_data,
            "PUBLIC" => &self.public,
            "USERPROFILE" => &self.user_profile,
            _ => return std::env::var(name).ok(),
        };
        Some(p.to_string_lossy().into_owned())
    }

    /// 路徑是否落在使用者可寫入的資料夾（AppData、Temp、Public、Downloads）。
    pub fn is_user_writable(&self, p: &str) -> bool {
        let lower = p.to_lowercase();
        [&self.local_appdata, &self.appdata, &self.temp, &self.public, &self.program_data]
            .iter()
            .any(|root| lower.starts_with(&root.to_string_lossy().to_lowercase()))
            || lower.contains(r"\appdata\")
            || lower.contains(r"\users\public\")
            || lower.contains(r"\downloads\")
    }
}

/// 去掉被其他根目錄包含的子目錄，避免重複掃描（%TEMP% 在 %LOCALAPPDATA% 底下）。
pub fn dedupe_nested(mut roots: Vec<PathBuf>) -> Vec<PathBuf> {
    roots.retain(|p| p.exists());
    let roots: Vec<PathBuf> = roots.iter().map(|p| long_path(p)).collect();
    let mut keep = Vec::new();
    for (i, p) in roots.iter().enumerate() {
        let inside_other = roots.iter().any(|other| is_within(p, other));
        let dup_earlier = roots[..i].iter().any(|o| is_within_or_eq(p, o));
        if !inside_other && !dup_earlier {
            keep.push(p.clone());
        }
    }
    keep
}

pub fn norm(p: &Path) -> String {
    p.to_string_lossy().trim_end_matches('\\').to_lowercase()
}

/// 不分大小寫的 `strip_prefix`，逐個路徑元件比較（Windows 路徑不分大小寫）。
pub fn strip_prefix_ci(path: &Path, root: &Path) -> Option<PathBuf> {
    let mut p = path.components();
    for r in root.components() {
        let pc = p.next()?;
        if pc.as_os_str().to_string_lossy().to_lowercase() != r.as_os_str().to_string_lossy().to_lowercase() {
            return None;
        }
    }
    Some(p.as_path().to_path_buf())
}

/// `path` 是否等於 `root` 或位在其底下。
pub fn is_within_or_eq(path: &Path, root: &Path) -> bool {
    strip_prefix_ci(path, root).is_some()
}

/// `path` 是否嚴格位在 `root` 底下（不含相等）。
pub fn is_within(path: &Path, root: &Path) -> bool {
    strip_prefix_ci(path, root).is_some_and(|rel| rel.components().next().is_some())
}

/// 轉成長檔名的絕對路徑（解開 8.3 短檔名），失敗時保持原樣。
pub fn long_path(p: &Path) -> PathBuf {
    match std::fs::canonicalize(p) {
        Ok(c) => {
            let s = c.to_string_lossy();
            match s.strip_prefix(r"\\?\UNC\") {
                Some(rest) => PathBuf::from(format!(r"\\{rest}")),
                None => PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()),
            }
        }
        Err(_) => p.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env() -> ScanEnv {
        ScanEnv {
            local_appdata: r"C:\U\AppData\Local".into(),
            appdata: r"C:\U\AppData\Roaming".into(),
            temp: r"C:\U\AppData\Local\Temp".into(),
            program_data: r"C:\ProgramData".into(),
            public: r"C:\Users\Public".into(),
            user_profile: r"C:\U".into(),
            system32: r"C:\Windows\System32".into(),
            quarantine_root: r"C:\U\AppData\Local\Aegis\Quarantine".into(),
            cache_path: r"C:\U\AppData\Local\Aegis\scan-cache.bin".into(),
            feeds_dir: r"C:\U\AppData\Local\Aegis\feeds".into(),
        }
    }

    #[test]
    fn prefix_checks_ignore_case_and_need_separator() {
        assert!(is_within(Path::new(r"c:\users\x\appdata\local\temp\a"), Path::new(r"C:\Users\X\AppData\Local\Temp")));
        assert!(!is_within(Path::new(r"C:\Q\Quarantine2\a"), Path::new(r"C:\Q\Quarantine")));
        assert!(!is_within(Path::new(r"C:\Q"), Path::new(r"C:\Q")));
        assert!(is_within_or_eq(Path::new(r"C:\Q"), Path::new(r"c:\q")));
        assert_eq!(
            strip_prefix_ci(Path::new(r"C:\A\b\C\d.txt"), Path::new(r"c:\a\B")).unwrap(),
            PathBuf::from(r"C\d.txt")
        );
    }

    #[test]
    fn expands_known_and_keeps_unknown() {
        let e = env();
        assert_eq!(e.expand(r"%LOCALAPPDATA%\x"), r"C:\U\AppData\Local\x");
        assert_eq!(e.expand(r"%NOPE_NOT_SET_123%\x"), r"%NOPE_NOT_SET_123%\x");
        assert_eq!(e.expand("100%"), "100%");
    }
}
