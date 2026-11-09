//! PE 檔的 Authenticode 雜湊（authentihash）。
//!
//! 驅動重新簽章後檔案雜湊會變，但 Authenticode 雜湊不含簽章本身，同一份程式碼不變。
//! 依 Microsoft「Windows Authenticode Portable Executable Signature Format」的步驟：
//! 雜湊標頭（跳過 CheckSum 與憑證表目錄項）→ 依檔案位置排序的各區段原始資料 → 區段之後、憑證表之外的尾端資料。

use sha2::{Digest, Sha256};

fn rd16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o.checked_add(2)?).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

fn rd32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o.checked_add(4)?).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// 不是有效 PE 或結構超出檔案範圍時回傳 None。
pub fn authentihash_sha256(d: &[u8]) -> Option<String> {
    if d.get(0..2)? != b"MZ" {
        return None;
    }
    let pe = rd32(d, 0x3c)? as usize;
    if d.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let coff = pe + 4;
    let num_sections = rd16(d, coff + 2)? as usize;
    let opt_size = rd16(d, coff + 16)? as usize;
    let opt = coff + 20;
    let (dd_count_off, dd_off) = match rd16(d, opt)? {
        0x10b => (opt + 92, opt + 96),
        0x20b => (opt + 108, opt + 112),
        _ => return None,
    };
    let checksum = opt + 64;
    let size_of_headers = rd32(d, opt + 60)? as usize;
    let dd_count = rd32(d, dd_count_off)? as usize;
    let cert_entry = dd_off + 4 * 8;
    let has_cert_entry = dd_count > 4;
    let (cert_off, cert_size) =
        if has_cert_entry { (rd32(d, cert_entry)? as usize, rd32(d, cert_entry + 4)? as usize) } else { (0, 0) };
    if size_of_headers > d.len() || checksum + 4 > size_of_headers {
        return None;
    }

    let mut h = Sha256::new();
    if has_cert_entry && cert_entry + 8 <= size_of_headers {
        h.update(&d[..checksum]);
        h.update(&d[checksum + 4..cert_entry]);
        h.update(&d[cert_entry + 8..size_of_headers]);
    } else {
        h.update(&d[..checksum]);
        h.update(&d[checksum + 4..size_of_headers]);
    }

    let table = opt + opt_size;
    let mut sections: Vec<(usize, usize)> = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = table + i * 40;
        let raw_size = rd32(d, s + 16)? as usize;
        let raw_ptr = rd32(d, s + 20)? as usize;
        if raw_size > 0 {
            sections.push((raw_ptr, raw_size));
        }
    }
    sections.sort_unstable();
    let mut hashed = size_of_headers;
    for (ptr, size) in sections {
        let end = ptr.checked_add(size)?;
        h.update(d.get(ptr..end)?);
        hashed += size;
    }

    // 區段之後的額外資料（不含憑證表）
    let tail_end = d.len().saturating_sub(cert_size);
    if tail_end > hashed {
        if cert_size > 0 && cert_off >= hashed && cert_off < tail_end {
            // 憑證表不在檔尾時只雜湊憑證表以外的部分
            h.update(&d[hashed..cert_off]);
            h.update(d.get(cert_off + cert_size..)?);
        } else {
            h.update(&d[hashed..tail_end]);
        }
    }
    Some(hex::encode(h.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_pe() {
        assert_eq!(authentihash_sha256(b"not a pe file"), None);
        assert_eq!(authentihash_sha256(b"MZ"), None);
    }

    #[test]
    fn signature_does_not_change_hash() {
        // 自製最小 PE32+：標頭 0x200、一個 0x200 區段，之後附加憑證表
        let mut d = vec![0u8; 0x400];
        d[0..2].copy_from_slice(b"MZ");
        d[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        d[0x80..0x84].copy_from_slice(b"PE\0\0");
        let coff = 0x84;
        d[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
        d[coff + 16..coff + 18].copy_from_slice(&240u16.to_le_bytes());
        let opt = coff + 20;
        d[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        d[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        d[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let sec = opt + 240;
        d[sec + 16..sec + 20].copy_from_slice(&0x200u32.to_le_bytes());
        d[sec + 20..sec + 24].copy_from_slice(&0x200u32.to_le_bytes());
        d[0x300] = 0xcc;
        let unsigned = authentihash_sha256(&d).unwrap();

        let mut signed = d.clone();
        signed.extend_from_slice(&[0xab; 0x40]);
        let cert_entry = opt + 112 + 32;
        signed[cert_entry..cert_entry + 4].copy_from_slice(&0x400u32.to_le_bytes());
        signed[cert_entry + 4..cert_entry + 8].copy_from_slice(&0x40u32.to_le_bytes());
        signed[opt + 64..opt + 68].copy_from_slice(&0x1234u32.to_le_bytes());
        assert_eq!(authentihash_sha256(&signed).unwrap(), unsigned, "憑證表與 CheckSum 不應影響雜湊");

        signed[0x300] = 0xcd;
        assert_ne!(authentihash_sha256(&signed).unwrap(), unsigned, "程式碼改變應改變雜湊");
    }
}
