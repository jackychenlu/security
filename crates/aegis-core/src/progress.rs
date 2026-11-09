//! 掃描進度與取消。掃描執行緒寫入，介面執行緒輪詢讀取，全部用原子操作，不阻塞掃描。

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Stage {
    Idle = 0,
    Processes = 1,
    Persistence = 2,
    Enumerating = 3,
    ScanningFiles = 4,
    Done = 5,
    Updating = 6,
    Drivers = 7,
}

impl Stage {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Stage::Processes,
            2 => Stage::Persistence,
            3 => Stage::Enumerating,
            4 => Stage::ScanningFiles,
            5 => Stage::Done,
            6 => Stage::Updating,
            7 => Stage::Drivers,
            _ => Stage::Idle,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Stage::Idle => "待命",
            Stage::Processes => "檢查執行中程序",
            Stage::Persistence => "檢查排程、Run 機碼、啟動資料夾",
            Stage::Enumerating => "列舉檔案",
            Stage::ScanningFiles => "掃描檔案",
            Stage::Done => "完成",
            Stage::Updating => "更新威脅情資",
            Stage::Drivers => "檢查驅動程式",
        }
    }
}

#[derive(Debug)]
pub struct ScanProgress {
    stage: AtomicU8,
    cancel: AtomicBool,
    /// 列舉到的檔案數（列舉階段會持續增加）。
    pub files_total: AtomicU64,
    /// 已處理的檔案數（含從快取略過的）。
    pub files_done: AtomicU64,
    /// 因快取命中而略過的檔案數。
    pub files_cached: AtomicU64,
    pub findings: AtomicU64,
    current: Mutex<String>,
    started: Mutex<Option<Instant>>,
    scan_started: Mutex<Option<Instant>>,
}

impl Default for ScanProgress {
    fn default() -> Self {
        Self {
            stage: AtomicU8::new(Stage::Idle as u8),
            cancel: AtomicBool::new(false),
            files_total: AtomicU64::new(0),
            files_done: AtomicU64::new(0),
            files_cached: AtomicU64::new(0),
            findings: AtomicU64::new(0),
            current: Mutex::new(String::new()),
            started: Mutex::new(None),
            scan_started: Mutex::new(None),
        }
    }
}

/// 給介面顯示用的一次性快照。
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub stage: Stage,
    pub files_total: u64,
    pub files_done: u64,
    pub files_cached: u64,
    pub findings: u64,
    pub current: String,
    pub elapsed_secs: f64,
    /// 只在掃描檔案階段、已有足夠樣本時提供。
    pub eta_secs: Option<f64>,
    pub cancelled: bool,
}

impl Snapshot {
    pub fn fraction(&self) -> f32 {
        if self.files_total == 0 { 0.0 } else { (self.files_done as f64 / self.files_total as f64) as f32 }
    }
}

impl ScanProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_stage(&self, s: Stage) {
        if s != Stage::Idle
            && let Ok(mut g) = self.started.lock()
        {
            g.get_or_insert_with(Instant::now);
        }
        if s == Stage::ScanningFiles
            && let Ok(mut g) = self.scan_started.lock()
        {
            *g = Some(Instant::now());
        }
        self.stage.store(s as u8, Ordering::Relaxed);
    }

    pub fn stage(&self) -> Stage {
        Stage::from_u8(self.stage.load(Ordering::Relaxed))
    }

    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Relaxed);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// 更新目前路徑。拿不到鎖就跳過，不讓掃描執行緒等介面。
    pub fn set_current(&self, s: &str) {
        if let Ok(mut g) = self.current.try_lock() {
            g.clear();
            g.push_str(s);
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let stage = self.stage();
        let files_total = self.files_total.load(Ordering::Relaxed);
        let files_done = self.files_done.load(Ordering::Relaxed);
        let elapsed_secs = self
            .started
            .lock()
            .ok()
            .and_then(|g| *g)
            .map(|t| t.elapsed().as_secs_f64())
            .unwrap_or(0.0);
        let eta_secs = (stage == Stage::ScanningFiles)
            .then(|| self.scan_started.lock().ok().and_then(|g| *g))
            .flatten()
            .and_then(|t| {
                let secs = t.elapsed().as_secs_f64();
                (files_done > 100 && secs > 1.0).then(|| {
                    let rate = files_done as f64 / secs;
                    files_total.saturating_sub(files_done) as f64 / rate
                })
            });
        Snapshot {
            stage,
            files_total,
            files_done,
            files_cached: self.files_cached.load(Ordering::Relaxed),
            findings: self.findings.load(Ordering::Relaxed),
            current: self.current.lock().map(|g| g.clone()).unwrap_or_default(),
            elapsed_secs,
            eta_secs,
            cancelled: self.is_cancelled(),
        }
    }
}
