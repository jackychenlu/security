//! 端到端測試：在暫存目錄建一組無害的仿案例結構，確認偵測 → 隔離 → 複查 → 還原整條流程。
//! 假樣本只是含特徵字串的文字檔與全零檔，不具任何執行能力。

use aegis_core::env::ScanEnv;
use aegis_core::finding::{Severity, Target};
use aegis_core::quarantine::Quarantine;
use aegis_core::progress::ScanProgress;
use aegis_core::rules::RuleSet;
use aegis_core::{ScanOptions, clean, run_scan};
use std::fs;
use std::path::{Path, PathBuf};

struct Fixture {
    base: PathBuf,
    env: ScanEnv,
}

impl Fixture {
    fn new(name: &str) -> Self {
        // 暫存目錄可能是 8.3 短檔名（例如 RUNNER~1），掃描回報的是長檔名，先轉成一致
        let temp = aegis_core::env::long_path(&std::env::temp_dir());
        let base = temp.join(format!("aegis-e2e-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let user = base.join("Users").join("tester");
        let local = user.join("AppData").join("Local");
        let env = ScanEnv {
            appdata: user.join("AppData").join("Roaming"),
            temp: local.join("Temp"),
            program_data: base.join("ProgramData"),
            public: base.join("Users").join("Public"),
            user_profile: user.clone(),
            system32: PathBuf::from(r"C:\Windows\System32"),
            quarantine_root: base.join("Quarantine"),
            cache_path: base.join("scan-cache.bin"),
            feeds_dir: base.join("feeds"),
            local_appdata: local,
        };
        for d in [&env.local_appdata, &env.appdata, &env.temp, &env.program_data] {
            fs::create_dir_all(d).unwrap();
        }
        Fixture { base, env }
    }

    fn write(&self, rel_to: &Path, rel: &str, content: &[u8]) -> PathBuf {
        let p = rel_to.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..")
}

/// 只含 YARA 規則所需特徵字串的文字檔，不是可執行的腳本。
const WSF_SIGNATURE_TEXT: &str = "detection fixture, not a script\n<job id=\nJScript\nWScript.Shell\n\
MSBUILDENABLEALLPROPERTYFUNCTIONS\nMSBUILDDISABLENODEREUSE\nMSBuild.exe\nx.csproj\n";

fn files_only(env: &ScanEnv) -> ScanOptions {
    ScanOptions {
        roots: Some(vec![env.user_profile.clone()]),
        full: false,
        files: true,
        persistence: false,
        processes: false,
        drivers: false,
        use_cache: false,
        update_feeds: false,
    }
}

#[test]
fn detects_isolates_and_restores_fixture_infection() {
    let fx = Fixture::new("full");
    let env = &fx.env;

    // S2 + YARA：系統快取目錄底下的假專案
    let pkg = env.local_appdata.join(r"Microsoft\Windows\Caches\DemoPackage");
    fx.write(&pkg, "DemoPackage.csproj", b"<Project />");
    fx.write(&pkg, "DemoPackage.wsf", WSF_SIGNATURE_TEXT.as_bytes());

    // 已知常駐目錄（IOC paths.persistence_dirs）
    let known = env.local_appdata.join(r"Renesas\Electronics Driver Service");
    fx.write(&known, "README.md", b"placeholder");

    // F1 + F2：仿 Ren'Py 誘餌套件
    let game = env.user_profile.join(r"Downloads\demo-game-1.0-pc");
    fx.write(&game, r"renpy\__init__.py", b"# placeholder");
    fx.write(&game, "Setup.exe", b"placeholder");
    fx.write(&game, "setup.py", b"# placeholder");
    fx.write(&game, r"data\.key", b"placeholder");
    let padded = game.join(r"lib\python_x64.bin");
    fs::create_dir_all(padded.parent().unwrap()).unwrap();
    fs::File::create(&padded).unwrap().set_len(60 * 1024 * 1024).unwrap();

    // 正常檔案，不應被判定
    fx.write(&env.local_appdata, r"SomeApp\settings.json", b"{}");

    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let report = run_scan(&rules, env, &files_only(env), &ScanProgress::new());

    let find = |t: &Target| report.verdicts.iter().find(|v| &v.target == t);
    let dir = |p: &Path| Target::Directory { path: p.to_path_buf() };

    let v_pkg = find(&dir(&pkg)).expect("假專案目錄應被 S2 判定");
    assert!(v_pkg.severity >= Severity::High);
    let wsf = Target::File { path: pkg.join("DemoPackage.wsf") };
    let v_wsf = find(&wsf).expect("WSF 特徵檔應被 YARA 命中");
    assert!(v_wsf.findings.iter().any(|f| f.rule == "yara:MSBuildLoader_WSF_Launcher"));

    assert_eq!(find(&dir(&known)).expect("已知常駐目錄").severity, Severity::Critical);

    let v_game = find(&dir(&game)).expect("誘餌遊戲目錄應被 F2 判定");
    assert_eq!(v_game.severity, Severity::High, "F2 + F2-data 兩條中強度應升級成高");
    let v_pad = find(&Target::File { path: padded.clone() }).expect("零填充檔");
    assert!(v_pad.findings.iter().any(|f| f.rule == "F1"));

    assert!(
        !report.verdicts.iter().any(|v| v.target.display_path().contains("SomeApp")),
        "正常檔案不應被判定"
    );

    // 隔離強度 ≥ 高的項目
    let q = Quarantine::new(&env.quarantine_root);
    let outcome = clean(&report.verdicts, Severity::High, &q);
    assert!(outcome.failures.is_empty(), "清除失敗：{:?}", outcome.failures);
    assert!(!pkg.exists() && !known.exists() && !game.exists());
    assert!(outcome.covered_by_parent >= 1, "WSF 應隨所在目錄一起隔離");

    // 複查：不應殘留高強度項目，隔離區本身也不應被掃到
    let after = run_scan(&rules, env, &files_only(env), &ScanProgress::new());
    let left: Vec<_> = after.verdicts.iter().filter(|v| v.severity >= Severity::High).collect();
    assert!(left.is_empty(), "殘留：{left:?}");

    // 還原誘餌遊戲目錄
    let entry = q
        .list()
        .unwrap()
        .into_iter()
        .find(|e| e.describe().contains("demo-game"))
        .unwrap();
    q.restore(&entry.id).unwrap();
    assert!(padded.exists() && game.join("Setup.exe").exists());
    assert_eq!(fs::metadata(&padded).unwrap().len(), 60 * 1024 * 1024);
}

#[test]
fn setup_py_rule_only_counts_for_setup_py() {
    let fx = Fixture::new("setuppy");
    let env = &fx.env;
    let body = b"# Copyright Tom Rothamel\nimport renpy.bootstrap\n";
    let dl = env.user_profile.join("Downloads");
    fx.write(&dl, r"g\game.py", body);
    fx.write(&dl, r"g\setup.py", body);

    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let report = run_scan(&rules, env, &files_only(env), &ScanProgress::new());
    let hits: Vec<String> = report
        .verdicts
        .iter()
        .filter(|v| v.findings.iter().any(|f| f.rule == "yara:RenPyLure_SetupPy_Bootstrap"))
        .map(|v| v.target.display_path())
        .collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].ends_with("setup.py"));
}

#[test]
fn cache_skips_unchanged_clean_files_and_rescans_changed_ones() {
    let fx = Fixture::new("cache");
    let env = &fx.env;
    let dl = env.user_profile.join("Downloads");
    for i in 0..20 {
        fx.write(&dl, &format!("tool{i}.exe"), b"MZ harmless placeholder");
    }
    let rules = RuleSet::load(&repo_root(), env).unwrap();
    // roots = None：掃 fixture 的預設範圍，快取才會寫入
    let opts = ScanOptions { roots: None, persistence: false, processes: false, drivers: false, ..ScanOptions::default() };

    let first = run_scan(&rules, env, &opts, &ScanProgress::new());
    assert_eq!(first.file_stats.files_cached, 0);
    assert!(env.cache_path.exists(), "第一次掃描後應寫入快取");

    let second = run_scan(&rules, env, &opts, &ScanProgress::new());
    assert_eq!(second.file_stats.files_cached, second.file_stats.files_seen, "未變動的乾淨檔案應全部略過");
    assert_eq!(second.file_stats.yara_scanned, 0);

    // 內容與大小改變的檔案要重掃，而且重掃時要抓到
    fx.write(&dl, "tool3.exe", WSF_SIGNATURE_TEXT.as_bytes());
    let third = run_scan(&rules, env, &opts, &ScanProgress::new());
    assert_eq!(third.file_stats.files_cached, third.file_stats.files_seen - 1);
    assert!(third.verdicts.iter().any(|v| v.target.display_path().ends_with("tool3.exe")));
}

/// 下載檔常解壓縮在 Downloads，完整掃描不能把自己的規則檔當成惡意程式。
#[test]
fn full_scan_skips_own_rule_files_only() {
    let fx = Fixture::new("own-rules");
    let env = &fx.env;
    let own = repo_root().join("rules").join("yara").join("renpy_msbuild_loader.yar");
    let dir = env.user_profile.join(r"Downloads\aegis\rules\yara");
    fx.write(&dir, "renpy_msbuild_loader.yar", &fs::read(own).unwrap());
    fx.write(&dir, "other.yar", WSF_SIGNATURE_TEXT.as_bytes());

    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let opts = ScanOptions { full: true, ..files_only(env) };
    let report = run_scan(&rules, env, &opts, &ScanProgress::new());
    let hits: Vec<_> = report.verdicts.iter().map(|v| v.target.display_path()).collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].ends_with("other.yar"), "{hits:?}");
}

#[test]
fn cancelled_scan_stops_and_does_not_save_cache() {
    let fx = Fixture::new("cancel");
    let env = &fx.env;
    fx.write(&env.user_profile.join("Downloads"), "a.exe", b"MZ");
    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let opts = ScanOptions { roots: None, persistence: false, processes: false, drivers: false, ..ScanOptions::default() };
    let progress = ScanProgress::new();
    progress.cancel();
    let report = run_scan(&rules, env, &opts, &progress);
    assert_eq!(report.file_stats.files_seen, 0);
    assert!(!env.cache_path.exists(), "取消的掃描不應寫入快取");
}

#[test]
fn staged_known_driver_in_user_dir_is_high() {
    use sha2::{Digest, Sha256};
    let fx = Fixture::new("driver");
    let env = &fx.env;
    // 假驅動：只是一段文字，雜湊放進測試用的 LOLDrivers 存檔
    let content = b"aegis driver fixture, not a driver";
    let sys = fx.write(&env.temp, "stage/fixture_driver.sys", content);
    let sha = hex::encode(Sha256::digest(content));
    fs::create_dir_all(&env.feeds_dir).unwrap();
    let feed = serde_json::json!({
        "source": "test",
        "fetched_unix": 0,
        "entries": [{"id": "t1", "name": "fixture_driver.sys", "malicious": false, "verified": true,
                     "sha256": [sha], "authentihash": []}]
    });
    fs::write(aegis_core::feeds::loldrivers_path(env), feed.to_string()).unwrap();

    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let report = run_scan(&rules, env, &files_only(env), &ScanProgress::new());
    let v = report
        .verdicts
        .iter()
        .find(|v| v.target == Target::File { path: aegis_core::env::long_path(&sys) })
        .expect("暫存在使用者目錄的已知驅動應被偵測");
    assert_eq!(v.severity, Severity::High, "LOLDrivers 中強度加上位置應升為高");
    assert!(v.findings.iter().any(|f| f.rule == "lol:vulnerable"));
    assert!(v.findings.iter().any(|f| f.rule == "D1"));
}

/// F5：需要真的 NTFS，檔案的替代資料串流才寫得進去。
#[test]
fn forged_zone_identifier_is_high() {
    let fx = Fixture::new("zone");
    let env = &fx.env;
    let dl = env.user_profile.join("Downloads");
    let mark = |name: &str, zone: Option<&str>| {
        let p = fx.write(&dl, name, b"harmless placeholder");
        if let Some(z) = zone {
            let mut stream = p.into_os_string();
            stream.push(":Zone.Identifier");
            fs::write(stream, format!("[ZoneTransfer]\r\nZoneId={z}\r\n")).unwrap();
        }
    };
    mark("forged.exe", Some("0"));
    mark("downloaded.exe", Some("3"));
    mark("local.exe", None);
    mark("notes.txt", Some("0"));

    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let report = run_scan(&rules, env, &files_only(env), &ScanProgress::new());
    let hits: Vec<_> = report.verdicts.iter().filter(|v| v.findings.iter().any(|f| f.rule == "F5")).collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].target.display_path().ends_with("forged.exe"));
    assert_eq!(hits[0].severity, Severity::High);
}

/// F6：封包裡的編譯腳本。內容只是特徵字串，不是可以執行的腳本。
#[test]
fn renpy_loader_script_in_archive_is_high() {
    use std::io::Write;
    let rpyc = |text: &str| {
        let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(text.as_bytes()).unwrap();
        let z = z.finish().unwrap();
        let mut out = b"RENPY RPC2".to_vec();
        for n in [1, 34, z.len() as u32, 0, 0, 0] {
            out.extend(n.to_le_bytes());
        }
        out.extend(z);
        out
    };
    let fx = Fixture::new("renpy");
    let env = &fx.env;
    let game = env.user_profile.join(r"Downloads\demo-game");
    fx.write(&game, r"data\lib.rpa", &rpyc("subprocess :Zone.Identifier fixture text"));
    fx.write(&game, r"game\script.rpyc", &rpyc("label start"));
    fx.write(&game, r"game\update.rpyc", &rpyc("subprocess requests.get"));
    fx.write(&game, r"renpy\common\00updater.rpyc", &rpyc("subprocess requests.get"));

    let rules = RuleSet::load(&repo_root(), env).unwrap();
    let report = run_scan(&rules, env, &files_only(env), &ScanProgress::new());
    let mut hits: Vec<_> = report
        .verdicts
        .iter()
        .filter(|v| v.findings.iter().any(|f| f.rule == "F6"))
        .map(|v| (v.target.display_path().rsplit('\\').next().unwrap().to_string(), v.severity))
        .collect();
    hits.sort();
    assert_eq!(hits, [("lib.rpa".to_string(), Severity::High), ("update.rpyc".to_string(), Severity::Medium)]);
}
