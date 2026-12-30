//! Aegis 圖形介面：掃描進度、結果勾選隔離、隔離區還原。掃描與清除都在背景執行緒，介面不會卡住。

#![windows_subsystem = "windows"]

use aegis_core::defender::{self, HealthReport, Status as HStatus};
use aegis_core::env::ScanEnv;
use aegis_core::finding::{Severity, Target, Verdict};
use aegis_core::progress::{ScanProgress, Snapshot, Stage};
use aegis_core::quarantine::{Entry, Quarantine};
use aegis_core::rules::{RuleSet, find_repo_root};
use aegis_core::{CleanOutcome, ScanOptions, ScanReport, clean_selected, run_scan};
use eframe::egui::{self, Color32, RichText};
use std::path::PathBuf;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1100.0, 720.0]).with_title("Aegis 防毒"),
        ..Default::default()
    };
    eframe::run_native("Aegis", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

/// egui 內建字型沒有中文，載入系統的正黑體／雅黑當備援字型。
fn install_cjk_font(ctx: &egui::Context) {
    let candidates = [r"C:\Windows\Fonts\msjh.ttc", r"C:\Windows\Fonts\msyh.ttc", r"C:\Windows\Fonts\mingliu.ttc"];
    let Some(bytes) = candidates.iter().find_map(|p| std::fs::read(p).ok()) else { return };
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert("cjk".into(), Arc::new(egui::FontData::from_owned(bytes)));
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        fonts.families.entry(family).or_default().push("cjk".into());
    }
    ctx.set_fonts(fonts);
}

#[derive(PartialEq, Eq, Clone, Copy)]
enum Tab {
    Scan,
    Health,
    Quarantine,
}

struct RunningScan {
    progress: Arc<ScanProgress>,
    handle: JoinHandle<ScanReport>,
}

struct App {
    env: ScanEnv,
    rules: Result<Arc<RuleSet>, String>,
    tab: Tab,
    // 掃描選項
    full: bool,
    no_cache: bool,
    files_only: bool,
    custom_path: String,
    // 狀態
    scan: Option<RunningScan>,
    last_snapshot: Option<Snapshot>,
    report: Option<ScanReport>,
    selected: Vec<bool>,
    cleaning: Option<JoinHandle<CleanOutcome>>,
    /// 這次送去隔離的判定在 `report.verdicts` 裡的索引（處理期間勾選框鎖住，結束後依它移除成功的項目）
    cleaning_chosen: Vec<usize>,
    messages: Vec<String>,
    quarantine_entries: Vec<Entry>,
    quarantine_msg: String,
    health: Option<HealthReport>,
    health_job: Option<JoinHandle<HealthReport>>,
    health_show_ok: bool,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_cjk_font(&cc.egui_ctx);
        let env = ScanEnv::from_system();
        let rules = find_repo_root()
            .ok_or_else(|| "找不到 rules 和 iocs 資料夾。請先把整個下載檔解壓縮，讓它們和程式放在一起".to_string())
            .and_then(|root| RuleSet::load(&root, &env).map_err(|e| format!("{e:#}")))
            .map(Arc::new);
        let mut app = Self {
            env,
            rules,
            tab: Tab::Scan,
            full: false,
            no_cache: false,
            files_only: false,
            custom_path: String::new(),
            scan: None,
            last_snapshot: None,
            report: None,
            selected: Vec::new(),
            cleaning: None,
            cleaning_chosen: Vec::new(),
            messages: Vec::new(),
            quarantine_entries: Vec::new(),
            quarantine_msg: String::new(),
            health: None,
            health_job: None,
            health_show_ok: false,
        };
        app.refresh_quarantine();
        app
    }

    fn quarantine(&self) -> Quarantine {
        Quarantine::new(self.env.quarantine_root.clone())
    }

    fn refresh_quarantine(&mut self) {
        match self.quarantine().list() {
            Ok(list) => self.quarantine_entries = list,
            Err(e) => self.quarantine_msg = format!("讀取隔離區失敗：{e:#}"),
        }
    }

    fn start_scan(&mut self) {
        let Ok(rules) = self.rules.clone() else { return };
        let path = self.custom_path.trim();
        let opts = ScanOptions {
            roots: (!path.is_empty()).then(|| vec![PathBuf::from(path)]),
            full: self.full,
            files: true,
            persistence: !self.files_only,
            processes: !self.files_only,
            drivers: !self.files_only,
            use_cache: !self.no_cache,
            update_feeds: true,
        };
        let env = self.env.clone();
        let progress = Arc::new(ScanProgress::new());
        let p = progress.clone();
        let handle = std::thread::spawn(move || run_scan(&rules, &env, &opts, &p));
        self.scan = Some(RunningScan { progress, handle });
        self.report = None;
        self.selected.clear();
        self.messages.clear();
    }

    /// 背景工作完成時收回結果。
    fn poll_jobs(&mut self) {
        if self.health_job.as_ref().is_some_and(|h| h.is_finished())
            && let Some(h) = self.health_job.take()
        {
            self.health = h.join().ok();
        }
        if let Some(s) = &self.scan {
            self.last_snapshot = Some(s.progress.snapshot());
            if s.handle.is_finished() {
                let s = self.scan.take().expect("已確認存在");
                match s.handle.join() {
                    Ok(report) => {
                        // 預設勾選強度 ≥ 高的項目
                        self.selected = report.verdicts.iter().map(|v| v.severity >= Severity::High).collect();
                        self.report = Some(report);
                    }
                    Err(_) => self.messages.push("掃描執行緒異常結束".into()),
                }
            }
        }
        if self.cleaning.as_ref().is_some_and(|h| h.is_finished()) {
            let h = self.cleaning.take().expect("已確認存在");
            match h.join() {
                Ok(outcome) => {
                    for (pid, name) in &outcome.terminated {
                        self.messages.push(format!("已結束程序 {name} (pid {pid})"));
                    }
                    for e in &outcome.isolated {
                        self.messages.push(format!("已隔離 [{}] {}", e.id, e.describe()));
                    }
                    if outcome.covered_by_parent > 0 {
                        self.messages.push(format!("另有 {} 個項目隨所在目錄一起隔離", outcome.covered_by_parent));
                    }
                    for (what, why) in &outcome.failures {
                        self.messages.push(format!("失敗：{what} — {why}"));
                    }
                    self.messages.push("處理完成。建議再掃描一次確認沒有殘留。".into());
                    // 只移除這次送出且成功處理的項目；沒送出的、失敗的（例如驅動只給處理指引）留在列表
                    let chosen = std::mem::take(&mut self.cleaning_chosen);
                    if let Some(r) = &mut self.report {
                        let failed: std::collections::HashSet<&str> =
                            outcome.failures.iter().map(|(what, _)| what.as_str()).collect();
                        let remove: Vec<bool> = (0..r.verdicts.len())
                            .map(|i| chosen.contains(&i) && !failed.contains(failure_key(&r.verdicts[i]).as_str()))
                            .collect();
                        let mut i = 0;
                        r.verdicts.retain(|_| {
                            let keep = !remove[i];
                            i += 1;
                            keep
                        });
                        self.selected = vec![false; r.verdicts.len()];
                    }
                }
                Err(_) => self.messages.push("清除執行緒異常結束".into()),
            }
            self.refresh_quarantine();
        }
    }

    fn start_clean(&mut self) {
        let Some(report) = &self.report else { return };
        let indices: Vec<usize> = self.selected.iter().enumerate().filter(|(_, s)| **s).map(|(i, _)| i).collect();
        let chosen: Vec<Verdict> = indices.iter().map(|&i| report.verdicts[i].clone()).collect();
        if chosen.is_empty() {
            return;
        }
        self.cleaning_chosen = indices;
        let q = self.quarantine();
        self.cleaning = Some(std::thread::spawn(move || {
            let refs: Vec<&Verdict> = chosen.iter().collect();
            clean_selected(&refs, &q)
        }));
    }

    fn ui_scan(&mut self, ui: &mut egui::Ui) {
        let busy = self.scan.is_some() || self.cleaning.is_some();
        ui.add_enabled_ui(!busy, |ui| {
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.full, "完整掃描（所有檔案跑 YARA）");
                ui.checkbox(&mut self.no_cache, "不用快取");
                ui.checkbox(&mut self.files_only, "只掃檔案");
            });
            ui.horizontal(|ui| {
                ui.label("掃描路徑：");
                ui.add(egui::TextEdit::singleline(&mut self.custom_path).hint_text("留空＝預設範圍（AppData、Downloads、Desktop、ProgramData、Public）").desired_width(600.0));
            });
        });

        ui.horizontal(|ui| {
            if self.scan.is_none() {
                let can = self.rules.is_ok() && self.cleaning.is_none();
                if ui.add_enabled(can, egui::Button::new(RichText::new("開始掃描").strong())).clicked() {
                    self.start_scan();
                }
            } else if let Some(s) = &self.scan {
                if s.progress.is_cancelled() {
                    ui.label("正在取消…");
                } else if ui.button("取消掃描").clicked() {
                    s.progress.cancel();
                }
            }
        });

        if let Some(snap) = &self.last_snapshot {
            ui.separator();
            progress_panel(ui, snap, self.scan.is_some());
        }

        if let Some(report) = &self.report {
            ui.separator();
            let s = &report.file_stats;
            ui.label(format!(
                "完成：檔案 {} 個（快取略過 {}、YARA {}、雜湊 {}、無法讀取 {}），耗時 {:.1} 秒{}",
                s.files_seen,
                s.files_cached,
                s.yara_scanned,
                s.hashed,
                s.errors,
                report.duration_ms as f64 / 1000.0,
                if s.cancelled { "（已取消，結果不完整）" } else { "" }
            ));
            for w in &report.warnings {
                ui.colored_label(Color32::YELLOW, format!("警告：{w}"));
            }
        }

        if !self.messages.is_empty() {
            ui.separator();
            for m in &self.messages {
                ui.label(m);
            }
        }

        let Some(report) = &self.report else { return };
        let mut do_clean = false;
        ui.separator();
        if report.verdicts.is_empty() {
            ui.label(RichText::new("沒有發現可疑項目。").color(Color32::LIGHT_GREEN));
        } else {
            let n_sel = self.selected.iter().filter(|s| **s).count();
            // 處理中鎖住勾選，結束時才能對得回這次送出的項目
            let editable = self.cleaning.is_none();
            ui.horizontal(|ui| {
                ui.label(format!("可疑項目 {} 個", report.verdicts.len()));
                if ui.add_enabled(editable, egui::Button::new("勾選高以上")).clicked() {
                    self.selected = report.verdicts.iter().map(|v| v.severity >= Severity::High).collect();
                }
                if ui.add_enabled(editable, egui::Button::new("全選")).clicked() {
                    self.selected.iter_mut().for_each(|s| *s = true);
                }
                if ui.add_enabled(editable, egui::Button::new("全不選")).clicked() {
                    self.selected.iter_mut().for_each(|s| *s = false);
                }
                let can = n_sel > 0 && self.cleaning.is_none() && self.scan.is_none();
                if ui.add_enabled(can, egui::Button::new(format!("隔離所選（{n_sel}）"))).clicked() {
                    do_clean = true;
                }
                if self.cleaning.is_some() {
                    ui.spinner();
                    ui.label("處理中…");
                }
            });
        }

        let editable = self.cleaning.is_none();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (i, v) in report.verdicts.iter().enumerate() {
                ui.horizontal(|ui| {
                    if let Some(sel) = self.selected.get_mut(i) {
                        ui.add_enabled(editable, egui::Checkbox::new(sel, ""));
                    }
                    ui.colored_label(severity_color(v.severity), format!("[{}]", v.severity));
                    ui.label(v.target.kind_label());
                    egui::CollapsingHeader::new(v.target.display_path()).id_salt(("verdict", i)).show(ui, |ui| {
                        for f in &v.findings {
                            ui.label(format!("{}（{}）：{}", f.rule, f.severity, f.detail));
                        }
                    });
                });
            }
            if !report.allowed.is_empty() {
                ui.separator();
                egui::CollapsingHeader::new(format!("命中規則但在允許清單內（{}）", report.allowed.len())).show(ui, |ui| {
                    for a in &report.allowed {
                        ui.label(format!("{} — {}", a.verdict.target.display_path(), a.reason));
                    }
                });
            }
        });
        if do_clean {
            self.start_clean();
        }
    }

    fn ui_health(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let busy = self.health_job.is_some();
            if ui.add_enabled(!busy, egui::Button::new(RichText::new("檢查 Defender").strong())).clicked() {
                self.health_job = Some(std::thread::spawn(defender::check));
            }
            if busy {
                ui.spinner();
                ui.label("檢查中…");
            }
            ui.checkbox(&mut self.health_show_ok, "顯示正常項目");
        });
        ui.label(RichText::new("只讀取設定，不會修改。修正指令需以系統管理員身分在 PowerShell 執行，請自行判斷。").weak());
        let Some(r) = &self.health else { return };
        ui.separator();
        ui.label(RichText::new(format!("整體：{}", r.worst().label())).strong().color(status_color(r.worst())));
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for (i, item) in r.items.iter().enumerate() {
                if !self.health_show_ok && item.status == HStatus::Ok {
                    continue;
                }
                ui.horizontal(|ui| {
                    ui.colored_label(status_color(item.status), format!("[{}]", item.status.label()));
                    ui.label(format!("{}：", item.area));
                    if item.detail.is_empty() && item.fix.is_none() {
                        ui.label(&item.title);
                    } else {
                        egui::CollapsingHeader::new(&item.title).id_salt(("health", i)).show(ui, |ui| {
                            if !item.detail.is_empty() {
                                ui.label(&item.detail);
                            }
                            if let Some(fix) = &item.fix {
                                ui.horizontal(|ui| {
                                    ui.label("修正：");
                                    ui.code(fix);
                                    if ui.small_button("複製").clicked() {
                                        ui.ctx().copy_text(fix.clone());
                                    }
                                });
                            }
                        });
                    }
                });
            }
        });
    }

    fn ui_quarantine(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("重新整理").clicked() {
                self.refresh_quarantine();
            }
            ui.label(format!("位置：{}", self.env.quarantine_root.display()));
        });
        if !self.quarantine_msg.is_empty() {
            ui.label(&self.quarantine_msg);
        }
        ui.separator();
        if self.quarantine_entries.is_empty() {
            ui.label("隔離區是空的。");
            return;
        }
        let mut restore: Option<String> = None;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for e in &self.quarantine_entries {
                ui.horizontal(|ui| {
                    if ui.button("還原").clicked() {
                        restore = Some(e.id.clone());
                    }
                    ui.colored_label(severity_color(e.severity), format!("[{}]", e.severity));
                    ui.label(format!("{}  {}  規則：{}", e.id, e.describe(), e.rules.join(", ")));
                });
            }
        });
        if let Some(id) = restore {
            self.quarantine_msg = match self.quarantine().restore(&id) {
                Ok(e) => format!("已還原：{}", e.describe()),
                Err(e) => format!("還原失敗：{e:#}"),
            };
            self.refresh_quarantine();
        }
    }
}

fn status_color(s: HStatus) -> Color32 {
    match s {
        HStatus::Risk => Color32::from_rgb(255, 80, 80),
        HStatus::Warn => Color32::from_rgb(230, 200, 60),
        HStatus::Info => Color32::from_rgb(120, 170, 255),
        HStatus::Unknown => Color32::GRAY,
        HStatus::Ok => Color32::LIGHT_GREEN,
    }
}

/// 與 `clean_selected` 記失敗時用的名稱相同（程序用「程序 名稱 (pid N)」，其他用 display_path），用來把失敗對回判定。
fn failure_key(v: &Verdict) -> String {
    match &v.target {
        Target::Process { pid, name, .. } => format!("程序 {name} (pid {pid})"),
        t => t.display_path(),
    }
}

fn severity_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgb(255, 80, 80),
        Severity::High => Color32::from_rgb(255, 140, 60),
        Severity::Medium => Color32::from_rgb(230, 200, 60),
        Severity::Low => Color32::GRAY,
    }
}

fn progress_panel(ui: &mut egui::Ui, s: &Snapshot, running: bool) {
    ui.label(RichText::new(format!("階段：{}", s.stage.label())).strong());
    let bar = if s.stage == Stage::ScanningFiles || s.stage == Stage::Done {
        egui::ProgressBar::new(if s.stage == Stage::Done { 1.0 } else { s.fraction() }).show_percentage()
    } else {
        egui::ProgressBar::new(0.0).animate(running).text("準備中…")
    };
    ui.add(bar);
    let mut line = format!("檔案 {}/{}", s.files_done, s.files_total);
    if s.files_cached > 0 {
        line.push_str(&format!("　快取略過 {}", s.files_cached));
    }
    line.push_str(&format!("　命中 {}　已用 {}", s.findings, fmt_secs(s.elapsed_secs)));
    if let Some(eta) = s.eta_secs {
        line.push_str(&format!("　剩餘約 {}", fmt_secs(eta)));
    }
    ui.label(line);
    if running && !s.current.is_empty() {
        ui.add(egui::Label::new(RichText::new(&s.current).weak().small()).truncate());
    }
}

fn fmt_secs(secs: f64) -> String {
    let s = secs as u64;
    format!("{}:{:02}", s / 60, s % 60)
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_jobs();
        if self.scan.is_some() || self.cleaning.is_some() || self.health_job.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(150));
        }

        egui::Panel::top("tabs").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, Tab::Scan, "掃描");
                ui.selectable_value(&mut self.tab, Tab::Health, "Defender 健康檢查");
                let label = format!("隔離區（{}）", self.quarantine_entries.len());
                ui.selectable_value(&mut self.tab, Tab::Quarantine, label);
                ui.separator();
                match &self.rules {
                    Ok(r) => ui.label(format!(
                        "規則：YARA {}、雜湊 {}、路徑 IOC {}、排程 IOC {}",
                        r.yara_rule_count,
                        r.hashes.len(),
                        r.path_patterns.len(),
                        r.task_names.len()
                    )),
                    Err(e) => ui.colored_label(Color32::RED, format!("規則載入失敗：{e}")),
                };
            });
        });

        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Scan => self.ui_scan(ui),
            Tab::Health => self.ui_health(ui),
            Tab::Quarantine => self.ui_quarantine(ui),
        });
    }
}
