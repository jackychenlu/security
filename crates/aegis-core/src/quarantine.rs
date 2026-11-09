//! 隔離區：清除一律先隔離、可還原，不直接刪除。
//!
//! 每筆隔離是 `<root>/<id>/`，內含 `manifest.json` 與 `payload/`。
//! 檔案移進來後一律加上 `.quarantine` 副檔名，避免被誤點執行。

use crate::finding::{Severity, Target, Verdict};
use crate::scan::persistence::hive;
use crate::win::tasks;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use winreg::RegValue;
use winreg::enums::*;

const SUFFIX: &str = ".quarantine";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Item {
    File { original: PathBuf, stored: PathBuf },
    Directory { original: PathBuf, stored: PathBuf },
    ScheduledTask { path: String, xml: String },
    RunValue { hive: String, key: String, name: String, vtype: String, data_hex: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub created_unix: u64,
    pub severity: Severity,
    pub rules: Vec<String>,
    pub item: Item,
}

impl Entry {
    pub fn describe(&self) -> String {
        match &self.item {
            Item::File { original, .. } => format!("檔案 {}", original.display()),
            Item::Directory { original, .. } => format!("目錄 {}", original.display()),
            Item::ScheduledTask { path, .. } => format!("排程 {path}"),
            Item::RunValue { hive, key, name, .. } => format!("Run 機碼 {hive}\\{key}\\{name}"),
        }
    }
}

pub struct Quarantine {
    root: PathBuf,
}

impl Quarantine {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn new_id(&self) -> Result<(String, PathBuf)> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        for n in 0..10_000 {
            let id = format!("{now}-{n:04}");
            let dir = self.root.join(&id);
            if !dir.exists() {
                fs::create_dir_all(&dir).with_context(|| format!("建立 {}", dir.display()))?;
                return Ok((id, dir));
            }
        }
        bail!("無法配置隔離編號")
    }

    /// 隔離一個判定結果。程序不在這裡處理（由呼叫端先結束）。
    pub fn isolate(&self, v: &Verdict) -> Result<Entry> {
        let (id, dir) = self.new_id()?;
        let result = self.isolate_into(v, &dir);
        let item = match result {
            Ok(item) => item,
            Err(e) => {
                let _ = fs::remove_dir_all(&dir);
                return Err(e);
            }
        };
        let entry = Entry {
            id,
            created_unix: SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
            severity: v.severity,
            rules: v.findings.iter().map(|f| f.rule.clone()).collect(),
            item,
        };
        fs::write(dir.join("manifest.json"), serde_json::to_vec_pretty(&entry)?)?;
        Ok(entry)
    }

    fn isolate_into(&self, v: &Verdict, dir: &Path) -> Result<Item> {
        let payload = dir.join("payload");
        match &v.target {
            Target::File { path } => {
                let stored = payload.join(path.file_name().context("檔名無效")?);
                fs::create_dir_all(&payload)?;
                move_path(path, &stored)?;
                neuter(&stored)?;
                Ok(Item::File { original: path.clone(), stored })
            }
            Target::Directory { path } => {
                let stored = payload.join(path.file_name().context("目錄名無效")?);
                fs::create_dir_all(&payload)?;
                move_path(path, &stored)?;
                neuter(&stored)?;
                Ok(Item::Directory { original: path.clone(), stored })
            }
            Target::ScheduledTask { path } => {
                let xml = tasks::list_tasks()?
                    .into_iter()
                    .find(|t| t.path.eq_ignore_ascii_case(path))
                    .map(|t| t.xml)
                    .with_context(|| format!("找不到排程 {path}"))?;
                tasks::delete_task(path)?;
                Ok(Item::ScheduledTask { path: path.clone(), xml })
            }
            Target::RunValue { hive: h, key, name } => {
                let k = hive(h)
                    .open_subkey_with_flags(key, KEY_READ | KEY_WRITE)
                    .with_context(|| format!("開啟 {h}\\{key}（HKLM 需要系統管理員）"))?;
                let val = k.get_raw_value(name)?;
                k.delete_value(name)?;
                Ok(Item::RunValue {
                    hive: h.clone(),
                    key: key.clone(),
                    name: name.clone(),
                    vtype: format!("{:?}", val.vtype),
                    data_hex: hex::encode(&val.bytes),
                })
            }
            Target::Process { .. } => bail!("程序不能隔離，應先結束"),
        }
    }

    pub fn list(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir(&self.root) else { return Ok(out) };
        for e in rd.filter_map(|e| e.ok()) {
            let m = e.path().join("manifest.json");
            if let Ok(text) = fs::read_to_string(&m)
                && let Ok(entry) = serde_json::from_str::<Entry>(&text)
            {
                out.push(entry);
            }
        }
        out.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(out)
    }

    pub fn restore(&self, id: &str) -> Result<Entry> {
        let dir = self.root.join(id);
        let entry: Entry = serde_json::from_str(
            &fs::read_to_string(dir.join("manifest.json")).with_context(|| format!("找不到隔離編號 {id}"))?,
        )?;
        match &entry.item {
            Item::File { original, stored } | Item::Directory { original, stored } => {
                if original.exists() {
                    bail!("原位置已有同名項目：{}", original.display());
                }
                unneuter(stored)?;
                if let Some(parent) = original.parent() {
                    fs::create_dir_all(parent)?;
                }
                move_path(stored, original)?;
            }
            Item::ScheduledTask { path, xml } => tasks::register_task(path, xml)?,
            Item::RunValue { hive: h, key, name, vtype, data_hex } => {
                let (k, _) = hive(h).create_subkey(key)?;
                let vtype = parse_reg_type(vtype).with_context(|| format!("不支援的機碼型別 {vtype}"))?;
                k.set_raw_value(name, &RegValue { bytes: hex::decode(data_hex)?.into(), vtype })?;
            }
        }
        fs::remove_dir_all(&dir)?;
        Ok(entry)
    }
}

fn parse_reg_type(s: &str) -> Option<RegType> {
    Some(match s {
        "REG_SZ" => REG_SZ,
        "REG_EXPAND_SZ" => REG_EXPAND_SZ,
        "REG_BINARY" => REG_BINARY,
        "REG_DWORD" => REG_DWORD,
        "REG_QWORD" => REG_QWORD,
        "REG_MULTI_SZ" => REG_MULTI_SZ,
        _ => return None,
    })
}

/// 惡意常駐包常把檔案設成唯讀（S6），移動與刪除前先清掉。
fn clear_readonly(p: &Path) -> Result<()> {
    for e in walkdir::WalkDir::new(p).into_iter().filter_map(|e| e.ok()) {
        if let Ok(m) = e.metadata() {
            let mut perm = m.permissions();
            if perm.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perm.set_readonly(false);
                let _ = fs::set_permissions(e.path(), perm);
            }
        }
    }
    Ok(())
}

fn move_path(from: &Path, to: &Path) -> Result<()> {
    clear_readonly(from)?;
    if fs::rename(from, to).is_ok() {
        return Ok(());
    }
    // 跨磁碟時 rename 會失敗，改成複製後刪除
    copy_recursive(from, to).with_context(|| format!("複製 {} → {}", from.display(), to.display()))?;
    if from.is_dir() {
        fs::remove_dir_all(from)
    } else {
        fs::remove_file(from)
    }
    .with_context(|| format!("刪除原檔 {}（可能正被程序使用）", from.display()))?;
    Ok(())
}

fn copy_recursive(from: &Path, to: &Path) -> Result<()> {
    if from.is_dir() {
        fs::create_dir_all(to)?;
        for e in fs::read_dir(from)? {
            let e = e?;
            copy_recursive(&e.path(), &to.join(e.file_name()))?;
        }
    } else {
        fs::copy(from, to)?;
    }
    Ok(())
}

fn files_under(p: &Path) -> Vec<PathBuf> {
    walkdir::WalkDir::new(p)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .map(|e| e.into_path())
        .collect()
}

fn neuter(p: &Path) -> Result<()> {
    for f in files_under(p) {
        let mut name = f.file_name().unwrap_or_default().to_os_string();
        name.push(SUFFIX);
        fs::rename(&f, f.with_file_name(name))?;
    }
    Ok(())
}

fn unneuter(p: &Path) -> Result<()> {
    for f in files_under(p) {
        let name = f.file_name().unwrap_or_default().to_string_lossy().into_owned();
        if let Some(orig) = name.strip_suffix(SUFFIX) {
            fs::rename(&f, f.with_file_name(orig))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::finding::Finding;

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("aegis-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn directory_roundtrip_with_readonly_files() {
        let base = tmp("q-roundtrip");
        let pkg = base.join("victim").join("pkg");
        fs::create_dir_all(pkg.join("sub")).unwrap();
        fs::write(pkg.join("a.txt"), b"a").unwrap();
        fs::write(pkg.join("sub").join("b.txt"), b"b").unwrap();
        let mut perm = fs::metadata(pkg.join("a.txt")).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(pkg.join("a.txt"), perm).unwrap();

        let q = Quarantine::new(base.join("q"));
        let target = Target::Directory { path: pkg.clone() };
        let v = Verdict {
            target: target.clone(),
            severity: Severity::High,
            score: 10,
            findings: vec![Finding { rule: "S2".into(), severity: Severity::High, target, detail: String::new() }],
        };
        let entry = q.isolate(&v).unwrap();
        assert!(!pkg.exists(), "原目錄應已移走");
        let Item::Directory { stored, .. } = &entry.item else { panic!() };
        assert!(stored.join("a.txt.quarantine").exists());
        assert!(stored.join("sub").join("b.txt.quarantine").exists());
        assert_eq!(q.list().unwrap().len(), 1);

        q.restore(&entry.id).unwrap();
        assert_eq!(fs::read(pkg.join("a.txt")).unwrap(), b"a");
        assert_eq!(fs::read(pkg.join("sub").join("b.txt")).unwrap(), b"b");
        assert!(q.list().unwrap().is_empty());
        fs::remove_dir_all(&base).unwrap();
    }
}
