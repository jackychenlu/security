use aegis_core::env::ScanEnv;
use aegis_core::feeds;
use aegis_core::finding::{Severity, Verdict};
use aegis_core::quarantine::Quarantine;
use aegis_core::rules::{RuleSet, find_repo_root};
use aegis_core::progress::{ScanProgress, Stage};
use aegis_core::{ScanOptions, ScanReport, clean, run_scan};
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use std::io::Write;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "aegis", version, about = "Aegis 防毒掃描器")]
struct Cli {
    /// 規則所在的資料夾（含 rules/yara、iocs）。預設從目前資料夾和 aegis.exe 的位置往上尋找
    #[arg(long, global = true)]
    rules: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 掃描並列出判定結果，不做任何變更
    Scan(ScanArgs),
    /// 掃描後隔離達到門檻的項目（可用 quarantine restore 還原）
    Clean {
        #[command(flatten)]
        scan: ScanArgs,
        /// 處理門檻：low / medium / high / critical
        #[arg(long, default_value = "high")]
        min_severity: String,
        /// 不詢問直接執行
        #[arg(long)]
        yes: bool,
    },
    /// 隔離區管理
    Quarantine {
        #[command(subcommand)]
        cmd: QCmd,
    },
    /// 編譯並檢查規則，顯示威脅情資狀態
    Rules,
    /// 立即下載最新威脅情資（LOLDrivers）。掃描時超過一天也會自動更新
    Update,
    /// 計算檔案的 SHA-256 與 Authenticode SHA-256，並比對 LOLDrivers
    Hash { files: Vec<PathBuf> },
    /// Defender 健康檢查：即時防護、竄改防護、排除清單、ASR 規則等（只讀不改）
    Health {
        /// 一併列出狀態正常的項目
        #[arg(long)]
        all: bool,
    },
}

#[derive(Subcommand)]
enum QCmd {
    /// 列出隔離項目
    List,
    /// 還原指定編號的隔離項目
    Restore { id: String },
}

#[derive(Args, Clone)]
struct ScanArgs {
    /// 只掃這些路徑（可重複）；不指定則掃預設的使用者可寫入位置
    #[arg(long = "path")]
    paths: Vec<PathBuf>,
    /// 對所有檔案跑 YARA，不只可執行內容
    #[arg(long)]
    full: bool,
    /// 只掃檔案，不檢查排程、Run 機碼、程序、驅動
    #[arg(long)]
    files_only: bool,
    /// 不連網更新威脅情資，只用本機現有資料
    #[arg(long)]
    offline: bool,
    /// 把完整結果寫成 JSON
    #[arg(long)]
    json: Option<PathBuf>,
    /// 不使用增量快取，所有檔案重新掃描
    #[arg(long)]
    no_cache: bool,
}

impl ScanArgs {
    fn options(&self) -> ScanOptions {
        ScanOptions {
            roots: (!self.paths.is_empty()).then(|| self.paths.clone()),
            full: self.full,
            files: true,
            persistence: !self.files_only,
            processes: !self.files_only,
            drivers: !self.files_only,
            use_cache: !self.no_cache,
            update_feeds: !self.offline,
        }
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let env = ScanEnv::from_system();
    let q = Quarantine::new(env.quarantine_root.clone());

    match cli.cmd {
        Cmd::Quarantine { cmd: QCmd::List } => {
            let entries = q.list()?;
            if entries.is_empty() {
                println!("隔離區是空的（{}）", q.root().display());
            }
            for e in entries {
                println!("{}  [{}]  {}  規則：{}", e.id, e.severity, e.describe(), e.rules.join(", "));
            }
            Ok(())
        }
        Cmd::Quarantine { cmd: QCmd::Restore { id } } => {
            let e = q.restore(&id)?;
            println!("已還原：{}", e.describe());
            Ok(())
        }
        Cmd::Health { all } => {
            let r = aegis_core::defender::check();
            for i in &r.items {
                if !all && i.status == aegis_core::defender::Status::Ok {
                    continue;
                }
                println!("[{}] {}：{}", i.status.label(), i.area, i.title);
                if !i.detail.is_empty() {
                    println!("    {}", i.detail);
                }
                if let Some(fix) = &i.fix {
                    println!("    修正：{fix}");
                }
            }
            let ok = r.items.iter().filter(|i| i.status == aegis_core::defender::Status::Ok).count();
            println!(
                "\n整體：{}（正常 {ok} 項，加 --all 列出）。修正指令需以系統管理員執行，Aegis 不會自動修改設定。",
                r.worst().label()
            );
            Ok(())
        }
        Cmd::Rules => {
            let rules = load_rules(cli.rules.as_ref(), &env)?;
            println!(
                "規則載入成功：YARA {} 條、已知雜湊 {} 筆、路徑 IOC {} 條、排程 IOC {} 筆、已知目錄 {} 個",
                rules.yara_rule_count,
                rules.hashes.len(),
                rules.path_patterns.len(),
                rules.task_names.len(),
                rules.known_dirs.len()
            );
            match feeds::load_drivers(&env) {
                Some(f) => println!(
                    "LOLDrivers：{} 個驅動、{} 個雜湊，{}更新（{}）",
                    f.entries.len(),
                    f.hash_count(),
                    age_text(f.fetched_unix),
                    feeds::loldrivers_path(&env).display()
                ),
                None => println!("LOLDrivers：尚未下載，請執行 aegis update"),
            }
            Ok(())
        }
        Cmd::Hash { files } => {
            let feed = feeds::load_drivers(&env);
            for f in files {
                let data = std::fs::read(&f).with_context(|| format!("讀取 {}", f.display()))?;
                let sha = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&data));
                let auth = aegis_core::pe::authentihash_sha256(&data);
                println!("{}", f.display());
                println!("  SHA-256              {sha}");
                println!("  Authenticode SHA-256 {}", auth.as_deref().unwrap_or("（不是 PE 檔）"));
                if let Some((e, kind)) = feed.as_ref().and_then(|fd| fd.lookup(&sha, auth.as_deref())) {
                    let what = if e.malicious { "惡意" } else { "有漏洞" };
                    println!("  LOLDrivers：{what}驅動 {}（比對 {}）https://www.loldrivers.io/drivers/{}/", e.name, kind.label(), e.id);
                }
            }
            Ok(())
        }
        Cmd::Update => {
            eprintln!("下載 {} …", feeds::LOLDRIVERS_URL);
            let s = feeds::update_drivers(&env)?;
            println!(
                "LOLDrivers 已更新：{} 個驅動（惡意 {}）、{} 個雜湊 → {}",
                s.drivers,
                s.malicious,
                s.hashes,
                feeds::loldrivers_path(&env).display()
            );
            Ok(())
        }
        Cmd::Scan(args) => {
            let rules = load_rules(cli.rules.as_ref(), &env)?;
            let report = scan_with_progress(&rules, &env, &args.options());
            print_report(&report);
            write_json(&args.json, &report)?;
            Ok(())
        }
        Cmd::Clean { scan, min_severity, yes } => {
            let min = Severity::parse(&min_severity).context("門檻只能是 low / medium / high / critical")?;
            let rules = load_rules(cli.rules.as_ref(), &env)?;
            let opts = scan.options();
            let report = scan_with_progress(&rules, &env, &opts);
            print_report(&report);
            write_json(&scan.json, &report)?;

            let todo: Vec<&Verdict> = report.verdicts.iter().filter(|v| v.severity >= min).collect();
            if todo.is_empty() {
                println!("\n沒有強度達到「{min}」的項目，不需處理。");
                return Ok(());
            }
            if !yes && !confirm(&format!("\n要處理上面 {} 個強度 ≥「{min}」的項目嗎？[y/N] ", todo.len()))? {
                println!("已取消。");
                return Ok(());
            }
            let outcome = clean(&report.verdicts, min, &q);
            println!();
            for (pid, name) in &outcome.terminated {
                println!("已結束程序 {name} (pid {pid})");
            }
            for e in &outcome.isolated {
                println!("已隔離 [{}] {}", e.id, e.describe());
            }
            if outcome.covered_by_parent > 0 {
                println!("另有 {} 個項目隨所在目錄一起隔離", outcome.covered_by_parent);
            }
            for (what, why) in &outcome.failures {
                println!("失敗：{what} — {why}");
            }

            println!("\n複查中…");
            let after = scan_with_progress(&rules, &env, &opts);
            let left: Vec<&Verdict> = after.verdicts.iter().filter(|v| v.severity >= min).collect();
            if left.is_empty() {
                println!("複查完成：沒有殘留強度 ≥「{min}」的項目。");
            } else {
                println!("複查發現 {} 個殘留項目：", left.len());
                for v in left {
                    print_verdict(v);
                }
                bail!("清除未完成");
            }
            Ok(())
        }
    }
}

/// 掃描時在 stderr 顯示單行進度，每 300 毫秒更新。
fn scan_with_progress(rules: &RuleSet, env: &ScanEnv, opts: &ScanOptions) -> ScanReport {
    let progress = ScanProgress::new();
    // run_scan panic 時不會走到 Stage::Done；thread::scope 又要等進度執行緒結束才把 panic 往外丟，
    // 所以用 drop guard 在離開範圍（含 unwind）時一定通知進度執行緒停下，避免整個程式卡住
    let stop = std::sync::atomic::AtomicBool::new(false);
    struct StopOnDrop<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for StopOnDrop<'_> {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::Relaxed);
        }
    }
    std::thread::scope(|s| {
        let p = &progress;
        let stop_flag = &stop;
        let ticker = s.spawn(move || {
            let mut last_len = 0usize;
            while p.stage() != Stage::Done && !stop_flag.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(300));
                let line = progress_line(&p.snapshot());
                let pad = last_len.saturating_sub(line.chars().count());
                eprint!("\r{line}{}", " ".repeat(pad));
                last_len = line.chars().count();
            }
            eprint!("\r{}\r", " ".repeat(last_len));
        });
        let guard = StopOnDrop(&stop);
        let report = run_scan(rules, env, opts, &progress);
        drop(guard);
        let _ = ticker.join();
        report
    })
}

fn progress_line(s: &aegis_core::progress::Snapshot) -> String {
    let mut line = format!("[{}] {:.0} 秒", s.stage.label(), s.elapsed_secs);
    if matches!(s.stage, Stage::Enumerating | Stage::ScanningFiles) {
        line.push_str(&format!("  檔案 {}/{}", s.files_done, s.files_total));
        if s.stage == Stage::ScanningFiles {
            line.push_str(&format!(" ({:.1}%)", s.fraction() * 100.0));
        }
        if s.files_cached > 0 {
            line.push_str(&format!("  快取略過 {}", s.files_cached));
        }
        if let Some(eta) = s.eta_secs {
            line.push_str(&format!("  剩餘約 {}:{:02}", eta as u64 / 60, eta as u64 % 60));
        }
    }
    if s.findings > 0 {
        line.push_str(&format!("  命中 {}", s.findings));
    }
    // 路徑只顯示結尾，避免換行
    let cur: Vec<char> = s.current.chars().collect();
    let tail: String = cur[cur.len().saturating_sub(50)..].iter().collect();
    if !tail.is_empty() {
        line.push_str(&format!("  …{tail}"));
    }
    line
}

fn load_rules(root: Option<&PathBuf>, env: &ScanEnv) -> Result<RuleSet> {
    let root = match root {
        Some(r) => r.clone(),
        None => find_repo_root().context("找不到 rules 和 iocs 資料夾，請和 aegis.exe 放在一起，或用 --rules 指定它們所在的資料夾")?,
    };
    RuleSet::load(&root, env)
}

fn print_verdict(v: &Verdict) {
    println!("[{}] {} {}", v.severity, v.target.kind_label(), v.target.display_path());
    for f in &v.findings {
        println!("    - {} ({})：{}", f.rule, f.severity, f.detail);
    }
}

fn print_report(r: &ScanReport) {
    println!("掃描範圍：");
    for root in &r.roots {
        println!("  {}", root.display());
    }
    let s = &r.file_stats;
    println!(
        "檔案 {} 個（快取略過 {}、YARA {}、雜湊 {}、無法讀取 {}），耗時 {:.1} 秒{}\n",
        s.files_seen,
        s.files_cached,
        s.yara_scanned,
        s.hashed,
        s.errors,
        r.duration_ms as f64 / 1000.0,
        if s.cancelled { "（已取消，結果不完整）" } else { "" }
    );
    if let Some(d) = &r.driver_stats {
        let loaded = d.loaded.map_or("無法取得".to_string(), |n| n.to_string());
        let feed = match d.feed_fetched_unix {
            Some(t) => format!("LOLDrivers {} 個雜湊，{}更新", d.feed_hashes, age_text(t)),
            None => "無 LOLDrivers 資料".into(),
        };
        println!(
            "驅動 {} 個（已載入 {loaded}、比對 {}、檔案不存在 {}、無法讀取 {}），{feed}\n",
            d.drivers, d.hashed, d.missing, d.errors
        );
    }
    for w in &r.warnings {
        println!("警告：{w}");
    }
    if r.verdicts.is_empty() {
        println!("沒有發現可疑項目。");
    } else {
        println!("發現 {} 個可疑項目：", r.verdicts.len());
        for v in &r.verdicts {
            print_verdict(v);
        }
    }
    if !r.allowed.is_empty() {
        println!("\n命中規則但在允許清單內（{} 個）：", r.allowed.len());
        for a in &r.allowed {
            println!("  {} — {}", a.verdict.target.display_path(), a.reason);
        }
    }
}

fn write_json(path: &Option<PathBuf>, report: &ScanReport) -> Result<()> {
    if let Some(p) = path {
        std::fs::write(p, serde_json::to_vec_pretty(report)?)?;
        println!("\n完整結果已寫入 {}", p.display());
    }
    Ok(())
}

fn age_text(fetched_unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let h = now.saturating_sub(fetched_unix) / 3600;
    if h < 1 { "剛".into() } else if h < 48 { format!("{h} 小時前") } else { format!("{} 天前", h / 24) }
}

fn confirm(prompt: &str) -> Result<bool> {
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}
