//! 端到端測試：在暫存目錄建一組無害的仿案例結構，確認偵測 → 隔離 → 複查 → 還原整條流程。
//! 假樣本只是含特徵字串的文字檔與全零檔，不具任何執行能力。

use aegis_core::env::ScanEnv;
use aegis_core::finding::{Severity, Target};
use aegis_core::quarantine::Quarantine;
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
        let base = std::env::temp_dir().join(format!("aegis-e2e-{name}-{}", std::process::id()));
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
    let report = run_scan(&rules, env, &files_only(env));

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
    let after = run_scan(&rules, env, &files_only(env));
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
    let report = run_scan(&rules, env, &files_only(env));
    let hits: Vec<String> = report
        .verdicts
        .iter()
        .filter(|v| v.findings.iter().any(|f| f.rule == "yara:RenPyLure_SetupPy_Bootstrap"))
        .map(|v| v.target.display_path())
        .collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].ends_with("setup.py"));
}
