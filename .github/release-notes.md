Aegis 是補 Defender 缺口的 Windows 掃描器，用這個 repo 的 YARA 規則、IOC 和行為規則檢查電腦。這是第一個 release。

English below.

## 下載和使用

1. 下載 `aegis-windows-x64.zip`（Windows 10 或 11，64 位元）。
2. 把**整個** zip 解壓縮到一個資料夾，`rules` 和 `iocs` 要和程式放在一起。
3. 點兩下 `aegis-gui.exe`，或在終端機執行 `.\aegis.exe scan`。

不用另外安裝東西。完整說明在 [README](https://github.com/jackychenlu/security#快速開始-)。

## 先知道這些

- `scan` 只讀不改。`clean` 會結束程序、隔離檔案、停用常駐項目，**請先看完掃描清單再執行**。檔案和常駐項目可以還原，被結束的程式沒存檔的內容會不見。
- 它不能取代防毒軟體，規則來自有限的案例，可能誤判或漏判。
- 檔案**沒有簽章**，Windows 可能會警告，防毒軟體也可能誤判。[處理方式在這裡](https://github.com/jackychenlu/security#-windows-或防毒軟體擋下下載檔)
- 掃描前會從 LOLDrivers 下載驅動情資。加上 `--offline` 就不連網。
- 下載檔不含任何惡意樣本，只有雜湊、路徑和特徵。IOC 裡的網域與 IP **請勿連線**。

---

Aegis is a Windows scanner that fills gaps Defender leaves, using the YARA rules, IOCs and behaviour rules in this repo. This is the first release. The program's own text is in Traditional Chinese.

Download `aegis-windows-x64.zip` (Windows 10 or 11, 64-bit), unpack the **whole** zip so that `rules` and `iocs` stay next to the program, then double-click `aegis-gui.exe` or run `.\aegis.exe scan` in a terminal. Nothing else has to be installed. More in the [README](https://github.com/jackychenlu/security/blob/main/README.en.md#quick-start-).

- `scan` only reads. `clean` ends processes, quarantines files and disables persistence entries, so **read the scan list first**. Files and persistence entries can be restored. Unsaved work in a program that was ended is lost.
- It does not replace your antivirus. The rules come from a limited number of cases, and may flag harmless files or miss harmful ones.
- The files are **not signed**, so Windows may warn and an antivirus may raise a false alarm. [What to do then](https://github.com/jackychenlu/security/blob/main/README.en.md#-windows-or-my-antivirus-blocks-the-download)
- Before a scan it downloads driver intelligence from LOLDrivers. `--offline` stays off the network.
- The download contains no malware samples, only hashes, paths and patterns. **Do not connect** to the domains and IPs in the IOCs.
