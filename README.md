# security

防毒軟體開發用的威脅情資、偵測規則與排查流程。內容來自實機感染案例的分析。

## 目錄

| 路徑 | 內容 |
|---|---|
| [`docs/case-studies/`](docs/case-studies/) | 個別惡意程式案例：攻擊鏈、時間軸、ATT&CK 對照、清除步驟 |
| [`docs/detection-heuristics.md`](docs/detection-heuristics.md) | 行為偵測規則（程序、常駐、檔案、網路），含訊號強度與已知誤判 |
| [`docs/triage-playbook.md`](docs/triage-playbook.md) | 手動排查流程，以及排查時確認為正常的誤判白名單 |
| [`docs/open-source-references.md`](docs/open-source-references.md) | 可參考的開源防毒／偵測專案，依角色分類並標明授權 |
| [`iocs/`](iocs/) | 機器可讀的 IOC（JSON）：雜湊、路徑、路徑正規式、排程、網路 |
| [`rules/yara/`](rules/yara/) | YARA 靜態規則 |

## 掃描器（Rust）

`crates/aegis-core` 是掃描與清除核心，`crates/aegis-cli` 是命令列程式，`crates/aegis-gui` 是圖形介面。規則直接讀本 repo 的 `rules/` 與 `iocs/`。

```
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

- 檢查範圍：YARA、已知雜湊、路徑 IOC、已知常駐目錄，加上 `detection-heuristics.md` 的 F1、F2、S1、S2、S4、S6、P1、P2、P6；常駐點包含排程、Run 機碼、啟動資料夾。
- 清除一律先隔離（`%LOCALAPPDATA%\Aegis\Quarantine`），檔案加上 `.quarantine` 副檔名；排程與 Run 機碼會備份，可以還原。
- 清除後會自動複查一次。
- 增量快取（`%LOCALAPPDATA%\Aegis\scan-cache.bin`）：乾淨且大小、修改時間都沒變的檔案下次跳過。規則檔任何變動、或快取超過 7 天就整份作廢重掃；有命中或讀取失敗的檔案從不快取。`--no-cache` 可強制全掃，只掃 `--path` 時只讀快取、不改寫。
- 命令列掃描時會在同一行顯示階段、檔案數、百分比、預估剩餘時間。
- 誤判白名單在 `rules/allowlist.json`，內容對應 `triage-playbook.md` 的誤判白名單。
- `cargo test` 包含端到端測試：用無害的假樣本跑完偵測、隔離、複查、還原整條流程。

## 案例

- [偽裝 Ren'Py 遊戲的 MSBuild 載入器](docs/case-studies/renpy-fake-game-msbuild-loader.md)：DLL 側載 → MSI → 7 份假 .NET 專案 + MSBuild 常駐，使用二進位填充躲避掃描、timestomp、程序防結束；BIOS 字串偵測虛擬機、偽造 ZoneId=0、forfiles 間接執行，散布站每次下載重新打包（Movavi、TortoiseSVN 兩種側載組）。

## 新增案例的慣例

1. 案例分析寫在 `docs/case-studies/<描述性名稱>.md`。
2. IOC 寫在 `iocs/<同名>.json`，欄位沿用現有檔案。
3. 靜態規則寫在 `rules/yara/<同名底線版>.yar`。
4. 新的行為規則加進 `detection-heuristics.md`，並標明來源案例。
5. 排查時確認為正常的項目加進 `triage-playbook.md` 的誤判白名單。
6. 歸屬未驗證的家族名稱一律標「未驗證」，不要憑單一來源下結論。
