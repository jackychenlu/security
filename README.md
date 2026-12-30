<div align="center">

<h1>security 🛡️</h1>

<p align="center">
  <img src="https://img.shields.io/badge/%E6%8E%83%E6%8F%8F%E5%99%A8-Aegis%EF%BC%8CRust-b7410e?style=for-the-badge" alt="掃描器: Aegis，Rust">
  <img src="https://img.shields.io/badge/%E7%B3%BB%E7%B5%B1-Windows-0078d4?style=for-the-badge" alt="系統: Windows">
  <img src="https://img.shields.io/badge/%E8%A6%8F%E5%89%87-YARA%20%C2%B7%20IOC%20%C2%B7%20%E8%A1%8C%E7%82%BA-b3261e?style=for-the-badge" alt="規則: YARA · IOC · 行為">
  <img src="https://img.shields.io/badge/%E6%83%A1%E6%84%8F%E6%A8%A3%E6%9C%AC-%E4%B8%8D%E5%90%AB%E4%BB%BB%E4%BD%95%E6%A8%A3%E6%9C%AC-2c7a4b?style=for-the-badge" alt="惡意樣本: 不含任何樣本">
  <img src="https://img.shields.io/badge/%E6%8E%88%E6%AC%8A-MIT-30363d?style=for-the-badge" alt="授權: MIT">
</p>

<h3><a href="README.en.md">English</a> | 繁體中文</h3>

防毒開發用的<b>威脅情資、偵測規則與排查流程</b>，<br>
再加上一個直接讀這些規則的 Windows 掃描器。

</div>

```mermaid
flowchart LR
    A["實機感染案例"] --> B["分析<br>攻擊鏈、時間軸"]
    B --> C["IOC<br>雜湊、路徑、排程"]
    B --> D["YARA 規則"]
    B --> E["行為規則"]
    B --> F["排查流程<br>誤判白名單"]
    C --> G["Aegis 掃描器"]
    D --> G
    E --> G
    F --> G
    G --> H["隔離，可以還原"]
```

內容來自實機感染案例的分析。案例文件已去除可識別個人的資訊；惡意基礎設施指標保留並標明信心等級。

> [!CAUTION]
> IOC 裡的網域與 IP 是惡意基礎設施，只供比對，**請勿連線**。這個 repo 不含任何惡意樣本，也請勿取得、執行或散布真實樣本。

## 功能特色 🎯

- [x] **案例分析**：攻擊鏈、時間軸、ATT&CK 對照、清除步驟
- [x] **機器可讀的 IOC**：雜湊、路徑、路徑正規式、排程、網路
- [x] **行為規則**都標明來源案例、訊號強度和已知誤判
- [x] **唯讀掃描**：先看清單，再決定要不要清除
- [x] **隔離取代刪除**：檔案、排程和 Run 機碼都可以還原
- [x] **驅動檢查**：用 LOLDrivers 比對有漏洞或惡意的驅動
- [x] **Defender 檢查**：核心防護設定有沒有打開，只讀不改
- [x] **命令列和圖形介面**

## 目錄 📁

| 路徑 | 內容 |
|---|---|
| [`docs/case-studies/`](docs/case-studies/) | 個別惡意程式案例：攻擊鏈、時間軸、ATT&CK 對照、清除步驟 |
| [`docs/detection-heuristics.md`](docs/detection-heuristics.md) | 行為偵測規則（程序、常駐、檔案、網路），含訊號強度與已知誤判 |
| [`docs/triage-playbook.md`](docs/triage-playbook.md) | 手動排查流程，以及排查時確認為正常的誤判白名單 |
| [`docs/open-source-references.md`](docs/open-source-references.md) | 可參考的開源防毒／偵測專案，依角色分類並標明授權 |
| [`iocs/`](iocs/) | 機器可讀的 IOC（JSON）：雜湊、路徑、路徑正規式、排程、網路 |
| [`rules/yara/`](rules/yara/) | YARA 靜態規則 |

## 環境需求 📦

| 需要 | 用途 |
| :-- | :-- |
| Windows 10 或 11，64 位元 | 執行掃描器 |
| Rust 和 cargo | 只有自己編譯時需要 |
| 網路 | 下載驅動情資；`--offline` 可以不連網 |

只看案例、規則和 IOC 的話，什麼都不用裝。

## 快速開始 🚀

1. 到[最新的 release](https://github.com/jackychenlu/security/releases/latest) 下載 `aegis-windows-x64.zip`。
2. 把**整個** zip 解壓縮到一個資料夾。`rules` 和 `iocs` 要和程式放在一起，少了就不能掃描。
3. 點兩下 `aegis-gui.exe` 打開圖形介面，或在那個資料夾打開終端機掃描：

```powershell
.\aegis.exe scan      # 唯讀掃描，不做任何變更
```

先看完掃描清單，確認沒有誤判，再執行 `clean`。如果 Windows 或防毒軟體擋下它，請看[常見問題](#-windows-或防毒軟體擋下下載檔)。

規則隨下載檔附上，之後新增的案例要下載新版才會有。想自己編譯，請看[掃描器（Rust）](#掃描器rust-)。

## 掃描器怎麼運作 🧭

```mermaid
flowchart TD
    S["aegis scan"] --> U["更新 LOLDrivers<br>超過一天才下載"]
    U --> F["檔案<br>YARA、雜湊、路徑"]
    U --> P["常駐點<br>排程、Run、啟動資料夾"]
    U --> D["驅動<br>雜湊比對"]
    F --> W{"在誤判白名單？"}
    P --> W
    D --> R
    W -->|"是"| N["略過"]
    W -->|"否"| R["清單<br>附訊號強度"]
    R --> C["aegis clean<br>強度高以上，先詢問"]
    C --> Q["隔離區<br>備份排程和機碼"]
    Q --> V["自動複查一次"]
    Q -.->|"quarantine restore"| O["還原"]
```

驅動只回報、不自動隔離，會列出停用服務的指令。

## 掃描器（Rust） 🔧

`crates/aegis-core` 是掃描與清除核心，`crates/aegis-cli` 是命令列程式，`crates/aegis-gui` 是圖形介面。規則直接讀本 repo 的 `rules/` 與 `iocs/`。

下面是自己編譯後的用法。用下載檔的話不用編譯，把 `target\release\` 換成 `.\` 就好。

```
git clone https://github.com/jackychenlu/security.git
cd security
cargo build --release
target\release\aegis-gui.exe                       # 圖形介面：進度條、勾選隔離、隔離區還原
target\release\aegis.exe rules                     # 編譯並檢查規則
target\release\aegis.exe scan                      # 唯讀掃描，不做任何變更
target\release\aegis.exe scan --path D:\Downloads  # 只掃指定路徑
target\release\aegis.exe clean                     # 掃描後隔離強度 ≥ 高的項目（會先詢問）
target\release\aegis.exe quarantine list           # 列出隔離項目
target\release\aegis.exe quarantine restore <id>   # 還原
target\release\aegis.exe health                    # Defender 與核心防護設定檢查（只讀不改）
target\release\aegis.exe update                    # 立即下載最新 LOLDrivers
target\release\aegis.exe hash <檔案>               # SHA-256、Authenticode SHA-256，並比對 LOLDrivers
```

- 定位是補 Defender 的缺口，不是取代它：
  - `health`：即時防護、竄改防護、定義檔、排除清單、ASR 規則、網路保護、受控資料夾存取，以及有漏洞驅動封鎖清單與記憶體完整性（HVCI）。一般權限讀不到排除清單，會標「無法檢查」。
  - 驅動掃描（BYOVD）：登錄檔的驅動服務、`System32\drivers`、已載入的驅動，用 [LOLDrivers](https://www.loldrivers.io/)（Apache-2.0）的檔案雜湊與 Authenticode 雜湊比對。微軟封鎖清單一季才更新、且為相容性保留部分驅動不擋。惡意＝確定、有漏洞＝中，放在使用者可寫入位置再加一條中（合計升為高）。使用者目錄裡的 `.sys` 也會比對，且不走快取。驅動只回報、不自動隔離，會列出停用服務的指令。
  - 威脅情資存在 `%LOCALAPPDATA%\Aegis\feeds`，掃描前超過一天自動重新下載；下載失敗沿用舊資料並顯示警告，`--offline` 不連網。

- 檢查範圍：YARA、已知雜湊、路徑 IOC、已知常駐目錄，加上 `detection-heuristics.md` 的 F1、F2、F5、F6、S1、S2、S4、S6、P1、P2、P6；常駐點包含排程、Run 機碼、啟動資料夾。
- F5 找出被寫成 `ZoneId=0` 的下載來源標記，也就是把下載來的執行檔偽裝成本機檔案、繞過 SmartScreen 的手法。
- F6 解開 Ren'Py 的 `.rpa`／`.rpyc`，檢查編譯過的遊戲腳本有沒有系統操作程式碼。只解壓縮後比對字串，不還原 pickle，也不執行腳本。在還沒執行遊戲之前就能掃：`aegis scan --files-only --path <解壓縮後的遊戲目錄>`。
- 清除依序做三件事：先結束清單上的程序，以及從要隔離的檔案或資料夾執行的程序；再備份並移除排程與 Run 機碼；最後把檔案和資料夾移進隔離區（`%LOCALAPPDATA%\Aegis\Quarantine`），檔案加上 `.quarantine` 副檔名。後兩項可以還原，但被結束的程式不會自動重開，還沒存檔的內容會不見。
- 清除後會自動複查一次。
- 增量快取（`%LOCALAPPDATA%\Aegis\scan-cache.bin`）：乾淨且大小、修改時間都沒變的檔案下次跳過。規則檔任何變動、或快取超過 7 天就整份作廢重掃；有命中或讀取失敗的檔案從不快取。`--no-cache` 可強制全掃，只掃 `--path` 時只讀快取、不改寫。
- 命令列掃描時會在同一行顯示階段、檔案數、百分比、預估剩餘時間。
- 誤判白名單在 `rules/allowlist.json`，內容對應 `triage-playbook.md` 的誤判白名單。
- `cargo test` 包含端到端測試：用無害的假樣本跑完偵測、隔離、複查、還原整條流程。

## 案例 🔬

- [偽裝 Ren'Py 遊戲的 MSBuild 載入器](docs/case-studies/renpy-fake-game-msbuild-loader.md)：DLL 側載 → MSI → 7 份假 .NET 專案 + MSBuild 常駐，使用二進位填充躲避掃描、timestomp、程序防結束；BIOS 字串偵測虛擬機、偽造 ZoneId=0、forfiles 間接執行，散布站每次下載重新打包（Movavi、TortoiseSVN 兩種側載組）。

## 新增案例的慣例 ✍️

1. 案例分析寫在 `docs/case-studies/<描述性名稱>.md`。
2. IOC 寫在 `iocs/<同名>.json`，欄位沿用現有檔案。
3. 靜態規則寫在 `rules/yara/<同名底線版>.yar`。
4. 新的行為規則加進 `detection-heuristics.md`，並標明來源案例。
5. 排查時確認為正常的項目加進 `triage-playbook.md` 的誤判白名單。
6. 歸屬未驗證的家族名稱一律標「未驗證」，不要憑單一來源下結論。

## 常見問題 🤔

### ❓ 有了它，還需要 Defender 嗎？

需要。它是補 Defender 的缺口，不是取代。

### ❓ Windows 或防毒軟體擋下下載檔

下載檔沒有用付費憑證簽章，所以 Windows 不知道是誰做的。檔案由 GitHub 直接用這個 repo 的程式碼編譯，release 裡的 `SHA256SUMS.txt` 列出檢查碼。

- **Windows 已保護您的電腦：** 按 **其他資訊**，再按 **仍要執行**。
- **[智慧型應用程式控制](https://support.microsoft.com/windows/smart-app-control-faq-285ea03d-fa88-4d56-882e-6698afdb7003)：** 開著時會擋下沒有簽章的程式，也不能只放行其中一個。
- **防毒軟體誤判：** 掃描器會結束程序、搬動檔案，下載檔裡的規則也寫著惡意程式的特徵，所以可能被誤判。請先核對檢查碼，不放心就自己編譯，不要為了它關掉防毒軟體。

### ❓ 掃出正常的程式

先查 [`docs/triage-playbook.md`](docs/triage-playbook.md) 的誤判白名單。確認沒問題的項目，可以加進 `rules/allowlist.json`。

### ❓ 清除後發現清錯了

用 `quarantine list` 找編號，再用 `quarantine restore <id>` 還原。

### ❓ `health` 顯示「無法檢查」

一般權限讀不到 Defender 的排除清單，請用系統管理員身分執行。

## 情資來源與授權 📝

- 本 repo 的程式碼、案例文件、IOC 與 YARA 規則以 [MIT License](LICENSE) 授權。
- 案例中的雜湊、路徑與行為來自作者實機感染後的現場分析與第二次取樣的靜態分析；家族歸屬等推測均標「未驗證」。公開沙盒（ANY.RUN、Triage）與 Malwarebytes 報告的說法在案例文件中逐處標明來源，僅作對照引用，未收錄其報告原文。
- IOC 中的網域與 IP 是惡意基礎設施指標，僅供偵測比對，**請勿連線**；其中 C2 IP 為 Cloudflare 共用位址，信心等級 low，不可單獨作為封鎖或判黑依據。
- 驅動威脅情資 [LOLDrivers](https://www.loldrivers.io/)（Apache-2.0）於執行期下載，不隨本 repo 散布；下載資料存放在使用者本機 `%LOCALAPPDATA%\Aegis\feeds`。
- `docs/open-source-references.md` 列出的第三方專案僅為連結與授權筆記，未收錄其程式碼或規則；引用前請依各專案授權辦理。

## 免責聲明 ⚠️

本工具是補強型掃描器，不是完整的防毒產品，也不保證能偵測或清除所有惡意程式。偵測規則來自有限案例，可能有誤判與漏判；`clean` 會結束程序、隔離檔案與停用常駐項目，執行前請先以 `scan` 唯讀檢查並確認清單。請勿取得、執行或散布真實惡意樣本；本 repo 不含任何惡意樣本，只有雜湊與行為紀錄。
