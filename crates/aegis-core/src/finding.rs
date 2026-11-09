//! 偵測結果的資料模型與評分聚合。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

/// 強度定義沿用 docs/detection-heuristics.md：
/// 高＝單獨命中即判定，中＝警告、與其他規則同時命中時升級，低＝只當加權。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn score(self) -> u32 {
        match self {
            Severity::Low => 1,
            Severity::Medium => 3,
            Severity::High => 10,
            Severity::Critical => 100,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Low => "低",
            Severity::Medium => "中",
            Severity::High => "高",
            Severity::Critical => "確定",
        };
        f.write_str(s)
    }
}

/// 規則命中的對象，也是清除時要處理的單位。
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    File { path: PathBuf },
    Directory { path: PathBuf },
    ScheduledTask { path: String },
    RunValue { hive: String, key: String, name: String },
    Process { pid: u32, name: String, exe: Option<PathBuf>, start_time: u64 },
    /// 核心驅動。只回報不自動隔離：停用驅動需要系統管理員，處理不當會無法開機。
    Driver { path: PathBuf, service: Option<String> },
}

impl Target {
    /// 用來比對允許清單的字串。
    pub fn display_path(&self) -> String {
        match self {
            Target::File { path } | Target::Directory { path } | Target::Driver { path, .. } => {
                path.display().to_string()
            }
            Target::ScheduledTask { path } => path.clone(),
            Target::RunValue { hive, key, name } => format!("{hive}\\{key}\\{name}"),
            Target::Process { pid, name, exe, .. } => match exe {
                Some(e) => format!("{} (pid {pid})", e.display()),
                None => format!("{name} (pid {pid})"),
            },
        }
    }

    pub fn kind_label(&self) -> &'static str {
        match self {
            Target::File { .. } => "檔案",
            Target::Directory { .. } => "目錄",
            Target::ScheduledTask { .. } => "排程",
            Target::RunValue { .. } => "Run 機碼",
            Target::Process { .. } => "程序",
            Target::Driver { .. } => "驅動",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// 規則代號，例如 `S2`、`yara:MSBuildLoader_WSF_Launcher`、`ioc:sha256`。
    pub rule: String,
    pub severity: Severity,
    pub target: Target,
    pub detail: String,
    /// 排程／Run 機碼實際執行的程式路徑（不含參數），供允許清單比對。
    /// 不拿整段命令列比對，因為參數可由攻擊者任意塞入允許清單內的字串。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

/// 同一個對象上所有命中的彙總。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub target: Target,
    pub severity: Severity,
    pub score: u32,
    pub findings: Vec<Finding>,
}

/// 中強度規則在同一對象上累積到這個分數就升級成高（兩條中＝6）。
const ESCALATE_TO_HIGH: u32 = 6;

pub fn aggregate(findings: Vec<Finding>) -> Vec<Verdict> {
    let mut by_target: BTreeMap<Target, Vec<Finding>> = BTreeMap::new();
    for f in findings {
        let list = by_target.entry(f.target.clone()).or_default();
        // 同一條規則在同一對象重複命中只算一次
        if !list.iter().any(|x| x.rule == f.rule) {
            list.push(f);
        }
    }
    let mut verdicts: Vec<Verdict> = by_target
        .into_iter()
        .map(|(target, findings)| {
            let score: u32 = findings.iter().map(|f| f.severity.score()).sum();
            let max = findings.iter().map(|f| f.severity).max().unwrap_or(Severity::Low);
            let severity = if score >= ESCALATE_TO_HIGH { max.max(Severity::High) } else { max };
            Verdict { target, severity, score, findings }
        })
        .collect();
    verdicts.sort_by(|a, b| b.severity.cmp(&a.severity).then(b.score.cmp(&a.score)));
    verdicts
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(rule: &str, sev: Severity, path: &str) -> Finding {
        Finding {
            rule: rule.into(),
            subject: None,
            severity: sev,
            target: Target::Directory { path: path.into() },
            detail: String::new(),
        }
    }

    #[test]
    fn two_mediums_on_same_target_escalate_to_high() {
        let v = aggregate(vec![f("F1", Severity::Medium, "a"), f("F2", Severity::Medium, "a")]);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].severity, Severity::High);
    }

    #[test]
    fn mediums_on_different_targets_stay_medium() {
        let v = aggregate(vec![f("F1", Severity::Medium, "a"), f("F2", Severity::Medium, "b")]);
        assert!(v.iter().all(|x| x.severity == Severity::Medium));
    }

    #[test]
    fn duplicate_rule_counts_once() {
        let v = aggregate(vec![f("F1", Severity::Medium, "a"), f("F1", Severity::Medium, "a")]);
        assert_eq!(v[0].severity, Severity::Medium);
        assert_eq!(v[0].findings.len(), 1);
    }
}
