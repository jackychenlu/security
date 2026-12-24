//! F6：Ren'Py 編譯腳本（`.rpyc`，或 `.rpa` 封包裡的）含系統操作程式碼。
//!
//! 腳本內容是 zlib 壓縮過的 pickle，YARA 直接比對 `.rpa` 看不到裡面的字串。
//! 這裡只解壓縮再比對字串，**絕不還原 pickle**（還原本身就能執行任意程式碼）。
//! 不必解析封包索引：每個腳本都以固定標頭開頭，直接在封包裡找標頭即可。

use crate::finding::Severity;
use flate2::read::ZlibDecoder;
use regex::bytes::Regex;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::LazyLock;

/// 腳本標頭；後面接著 (區塊編號, 位移, 長度) 的表，位移從標頭開始算，編號 0 結束。
const MAGIC: &[u8] = b"RENPY RPC2";
const MAX_SLOTS: usize = 16;
const CHUNK: usize = 1 << 20;
/// 單一區塊與整個檔案解壓後的上限，避免解壓縮炸彈。
const MAX_SLOT_OUTPUT: u64 = 16 << 20;
const MAX_FILE_OUTPUT: u64 = 512 << 20;
/// 每個區塊至少算這麼多，否則塞滿空區塊的封包可以讓掃描跑不完。
const MIN_SLOT_COST: u64 = 4096;
/// 遠多於真的遊戲會有的腳本數；只是避免塞滿標頭的檔案耗光記憶體。
const MAX_SCRIPTS: usize = 100_000;

static MAGIC_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new("RENPY RPC2").expect("固定樣式"));

/// (說明, 是否只有惡意載入器才會用到, 樣式)。
static SIGNS: LazyLock<Vec<(&str, bool, Regex)>> = LazyLock::new(|| {
    [
        ("改寫下載來源標記 Zone.Identifier", true, r"(?i)Zone\.Identifier"),
        // 腳本原始碼裡的反斜線可能寫成一個或兩個
        ("讀取 BIOS 資訊（偵測虛擬機）", true, r"(?i)HARDWARE\\{1,2}DESCRIPTION\\{1,2}System\\{1,2}BIOS"),
        ("用 forfiles.exe 間接執行", true, r"(?i)forfiles(\.exe)?\b"),
        ("啟動外部程式", false, r"\bsubprocess\b"),
        ("連網下載", false, r"\brequests\.get\b|\burlopen\b|\burlretrieve\b"),
        ("解碼 data/ 裡的隱藏檔", false, r#"(?s)b64decode.{0,4000}data[/\\]{1,2}\.|data[/\\]{1,2}\..{0,4000}b64decode"#),
    ]
    .into_iter()
    .map(|(what, strong, re)| (what, strong, Regex::new(re).expect("固定樣式")))
    .collect()
});

pub fn is_script(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("rpa") || e.eq_ignore_ascii_case("rpyc"))
}

/// 檢查一個 `.rpa`／`.rpyc`，回傳最嚴重的命中（強度, 說明）。
pub fn check_script(path: &Path) -> io::Result<Option<(Severity, String)>> {
    let mut f = File::open(path)?;
    let mut worst: Option<(Severity, String)> = None;
    let mut budget = MAX_FILE_OUTPUT;
    let (scripts, mut skipped) = find_scripts(&mut f)?;
    for at in scripts {
        // 同一個腳本的各區塊是同一份內容的不同階段，合在一起看
        let mut hits = [false; 6];
        for (start, len) in slots(&mut f, at)? {
            let limit = budget.min(MAX_SLOT_OUTPUT);
            if limit == 0 {
                skipped = true;
                break;
            }
            f.seek(SeekFrom::Start(at.saturating_add(start)))?;
            let mut text = Vec::new();
            // 資料損壞時用已經解出來的部分繼續比對，不能因為尾端壞掉就放過
            let _ = ZlibDecoder::new(BufReader::new((&mut f).take(len))).take(limit).read_to_end(&mut text);
            skipped |= text.len() as u64 == limit;
            budget = budget.saturating_sub((text.len() as u64).max(MIN_SLOT_COST));
            for (hit, (_, _, re)) in hits.iter_mut().zip(SIGNS.iter()) {
                *hit = *hit || re.is_match(&text);
            }
        }
        let found: Vec<&(&str, bool, Regex)> =
            SIGNS.iter().zip(hits).filter_map(|(s, hit)| hit.then_some(s)).collect();
        if found.len() < 2 {
            continue;
        }
        // 正版遊戲也可能檢查更新、開啟存檔資料夾，所以全是一般功能時只列警告
        let severity = if found.iter().any(|s| s.1) { Severity::High } else { Severity::Medium };
        if worst.as_ref().is_none_or(|(s, _)| severity > *s) {
            let what: Vec<&str> = found.iter().map(|s| s.0).collect();
            worst = Some((severity, format!("Ren'Py 編譯腳本含系統操作程式碼：{}", what.join("、"))));
        }
    }
    // 塞滿假標頭就能躲過檢查的話，等於沒有檢查；看不完就要說
    if skipped && worst.is_none() {
        worst = Some((Severity::Medium, "Ren'Py 腳本大到或多到不合理，只檢查了一部分".into()));
    }
    Ok(worst)
}

/// 每個腳本標頭在檔案裡的位置，以及是否超過上限而沒有找完。分段讀，不把整個封包放進記憶體。
fn find_scripts(f: &mut File) -> io::Result<(Vec<u64>, bool)> {
    let mut out = Vec::new();
    let mut buf = Vec::with_capacity(CHUNK + MAGIC.len());
    let mut base = 0u64;
    loop {
        let read = f.by_ref().take(CHUNK as u64).read_to_end(&mut buf)?;
        out.extend(MAGIC_RE.find_iter(&buf).map(|m| base + m.start() as u64));
        if out.len() > MAX_SCRIPTS {
            out.truncate(MAX_SCRIPTS);
            return Ok((out, true));
        }
        if read == 0 {
            return Ok((out, false));
        }
        // 標頭可能剛好被切在兩段之間；留下不足一個標頭的尾巴，不會重複算到
        let drop = buf.len().saturating_sub(MAGIC.len() - 1);
        buf.drain(..drop);
        base += drop as u64;
    }
}

fn slots(f: &mut File, at: u64) -> io::Result<Vec<(u64, u64)>> {
    let mut table = Vec::new();
    f.seek(SeekFrom::Start(at + MAGIC.len() as u64))?;
    f.by_ref().take((MAX_SLOTS * 12) as u64).read_to_end(&mut table)?;
    let word = |b: &[u8]| u64::from(u32::from_le_bytes(b.try_into().expect("剛好 4 位元組")));
    Ok(table
        .chunks_exact(12)
        .take_while(|e| word(&e[..4]) != 0)
        .map(|e| (word(&e[4..8]), word(&e[8..])))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::path::PathBuf;

    /// 照 RPC2 格式包裝文字；內容只是字串，不是可以執行的腳本。
    fn rpyc(slots: &[&str]) -> Vec<u8> {
        let mut table = MAGIC.to_vec();
        let mut body = Vec::new();
        let head = MAGIC.len() + 12 * (slots.len() + 1);
        for (i, text) in slots.iter().enumerate() {
            let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
            z.write_all(text.as_bytes()).unwrap();
            let z = z.finish().unwrap();
            for n in [i + 1, head + body.len(), z.len()] {
                table.extend((n as u32).to_le_bytes());
            }
            body.extend(z);
        }
        table.extend([0; 12]);
        table.extend(body);
        table
    }

    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn check(name: &str, data: &[u8]) -> Option<(Severity, String)> {
        let t = Temp(std::env::temp_dir().join(format!("aegis-renpy-{}-{name}", std::process::id())));
        std::fs::write(&t.0, data).unwrap();
        check_script(&t.0).unwrap()
    }

    const LOADER: &str = r"import subprocess  open(p + ':Zone.Identifier')  HARDWARE\\DESCRIPTION\\System\\BIOS";

    #[test]
    fn loader_script_inside_an_archive_is_high() {
        let mut rpa = b"RPA-3.0 0000000000000000 00000000\n".to_vec();
        rpa.extend(rpyc(&["label start: 'hello'"]));
        rpa.extend(rpyc(&["", LOADER]));
        rpa.extend(b"index");
        let (severity, detail) = check("loader.rpa", &rpa).unwrap();
        assert_eq!(severity, Severity::High);
        assert!(detail.contains("Zone.Identifier") && detail.contains("BIOS") && detail.contains("外部程式"));
    }

    #[test]
    fn ordinary_scripts_are_not_reported() {
        assert_eq!(check("plain.rpyc", &rpyc(&["label start: 'hello'"])), None);
        // 單獨一項不算；分散在不同腳本也不合併計算
        let mut rpa = rpyc(&["import subprocess"]);
        rpa.extend(rpyc(&["requests.get(url)"]));
        assert_eq!(check("single.rpa", &rpa), None);
        // 沒有壓縮的同樣文字不是腳本
        assert_eq!(check("text.rpa", LOADER.as_bytes()), None);
    }

    #[test]
    fn general_features_together_are_only_a_warning() {
        let hit = check("update.rpyc", &rpyc(&["import subprocess\nrequests.get(url)"])).unwrap();
        assert_eq!(hit.0, Severity::Medium);
    }

    #[test]
    fn header_split_between_chunks_is_found_once() {
        for cut in 0..=MAGIC.len() {
            let mut rpa = vec![b'x'; CHUNK - cut];
            rpa.extend(rpyc(&[LOADER]));
            let t = Temp(std::env::temp_dir().join(format!("aegis-renpy-{}-cut{cut}", std::process::id())));
            std::fs::write(&t.0, &rpa).unwrap();
            assert_eq!(find_scripts(&mut File::open(&t.0).unwrap()).unwrap(), (vec![(CHUNK - cut) as u64], false), "{cut}");
            assert!(check_script(&t.0).unwrap().is_some(), "{cut}");
        }
    }

    #[test]
    fn damaged_data_does_not_panic_and_keeps_what_was_readable() {
        let pad = "x".repeat(100) + LOADER;
        let whole = rpyc(&[&pad]);
        for len in 0..whole.len() {
            check("short.rpyc", &whole[..len]);
        }
        // 只少了結尾的檢查碼，內容已經解得出來
        assert!(check("tail.rpyc", &whole[..whole.len() - 2]).is_some());
        // 位移、長度指到檔案外面
        let mut bad = MAGIC.to_vec();
        for _ in 0..40 {
            bad.extend([0xff; 12]);
        }
        assert_eq!(check("bad.rpyc", &bad), None);
    }

    #[test]
    fn output_is_capped() {
        // 解開有 40 MB；特徵放在上限之後，確認真的只解到上限
        let bomb = "0".repeat(40 << 20) + LOADER;
        let (severity, detail) = check("bomb.rpyc", &rpyc(&[&bomb])).unwrap();
        assert_eq!(severity, Severity::Medium);
        assert!(detail.contains("只檢查了一部分") && !detail.contains("Zone.Identifier"));
    }

    #[test]
    fn archives_stuffed_with_headers_are_bounded_and_reported() {
        // 標頭數超過上限；真的腳本放在最後面
        let mut rpa = MAGIC.repeat(MAX_SCRIPTS + 1);
        rpa.extend(rpyc(&[LOADER]));
        assert_eq!(check("headers.rpa", &rpa).unwrap().0, Severity::Medium);
        // 標頭沒超過上限，但每個都指向幾乎沒有內容的區塊
        let empty = rpyc(&["", "", "", "", "", "", "", "", "", ""]);
        let many = empty.repeat((MAX_FILE_OUTPUT / MIN_SLOT_COST / 10) as usize + 1);
        assert_eq!(check("slots.rpa", &many).unwrap().0, Severity::Medium);
    }
}
