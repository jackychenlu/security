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
}

fn var(name: &str, fallback: &str) -> PathBuf {
    std::env::var_os(name).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(fallback))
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
    let lowered: Vec<String> = roots.iter().map(|p| norm(p)).collect();
    let mut keep = Vec::new();
    for (i, p) in roots.iter().enumerate() {
        let inside_other = lowered.iter().enumerate().any(|(j, other)| {
            i != j && lowered[i] != *other && lowered[i].starts_with(&format!("{other}\\"))
        });
        let dup_earlier = lowered[..i].contains(&lowered[i]);
        if !inside_other && !dup_earlier {
            keep.push(p.clone());
        }
    }
    keep
}

pub fn norm(p: &Path) -> String {
    p.to_string_lossy().trim_end_matches('\\').to_lowercase()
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
        }
    }

    #[test]
    fn expands_known_and_keeps_unknown() {
        let e = env();
        assert_eq!(e.expand(r"%LOCALAPPDATA%\x"), r"C:\U\AppData\Local\x");
        assert_eq!(e.expand(r"%NOPE_NOT_SET_123%\x"), r"%NOPE_NOT_SET_123%\x");
        assert_eq!(e.expand("100%"), "100%");
    }
}
