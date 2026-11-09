# 開源防毒／偵測專案參考

開發防毒軟體時可以參考或直接使用的 GitHub 專案，依「在防毒軟體裡扮演哪個角色」分類。
授權欄決定能不能把程式碼或規則**直接放進產品**，引用前先看授權。

授權速查：
- **可直接嵌入**（含閉源商用）：MIT、BSD、Apache-2.0、MS-PL。
- **嵌入後整個產品要開源**：GPL-2.0、GPL-3.0、AGPL-3.0。可以讀、可以學設計，複製程式碼要小心。
- **規則專用授權**：DRL 1.1（可商用，須保留出處）、Elastic License 2.0（可讀可用，不可做成託管服務轉售）。
- **非開源**：Comodo CASL，只能看。

## 1. 掃描引擎（靜態偵測核心）

| 專案 | 語言 | 授權 | 參考重點 |
|---|---|---|---|
| [VirusTotal/yara-x](https://github.com/VirusTotal/yara-x) | Rust | BSD-3 | YARA 的新一代實作，官方後繼者。最適合直接嵌入當比對核心，本 repo 的 `rules/yara/` 可以直接用 |
| [VirusTotal/yara](https://github.com/VirusTotal/yara) | C | BSD-3 | 原版 YARA，生態最大；`hash`、`pe` 模組 |
| [Cisco-Talos/clamav](https://github.com/Cisco-Talos/clamav) | C | GPL-2.0 | 最成熟的開源防毒引擎：特徵庫格式、壓縮檔／安裝檔解包、脫殼、掃描上限設計 |
| [hanul93/kicomav](https://github.com/hanul93/kicomav) | Python | MIT | 外掛式引擎架構，偵測與**清除（disinfect）**分開設計，程式量小，適合讀架構 |
| [Raspirus/raspirus](https://github.com/Raspirus/raspirus) | Rust | GPL-3.0 | 以 YARA-X 為核心的桌面掃描器（含 GUI），看「引擎＋規則更新＋介面」怎麼組起來 |

## 2. IOC＋YARA 掃描器（與本 repo 的 `iocs/` 結構最接近）

| 專案 | 語言 | 授權 | 參考重點 |
|---|---|---|---|
| [Neo23x0/Loki-RS](https://github.com/Neo23x0/Loki-RS) | Rust | GPL-3.0 | 多執行緒 YARA＋IOC 掃描（Loki 的 Rust 重寫） |
| [Neo23x0/Loki](https://github.com/Neo23x0/Loki) | Python | GPL-3.0 | 檔名正規式 IOC（`正規式;分數`）、雜湊 IOC、評分制，跟本 repo 的 `path_patterns_regex` 概念一致 |
| [spyre-project/spyre](https://github.com/spyre-project/spyre) | Go | LGPL-3.0 | 單一執行檔的 YARA IOC 掃描器 |

## 3. 即時防護／行為偵測（EDR 類）

| 專案 | 語言 | 授權 | 參考重點 |
|---|---|---|---|
| [rabbitstack/fibratus](https://github.com/rabbitstack/fibratus) | Go | Apache-2.0 | 以 ETW 做即時偵測，有自己的規則語言（程序樹、檔案、登錄、網路序列），最接近 `detection-heuristics.md` 的 P／S 類規則 |
| [ComodoSecurity/openedr](https://github.com/ComodoSecurity/openedr) | C++ | CASL（非開源） | 完整 EDR：核心驅動＋使用者層代理程式。只能參考架構 |
| [jonny-jhnson/JonMon](https://github.com/jonny-jhnson/JonMon) | C++ | MIT | ETW＋核心回呼收集遙測的研究型專案 |
| [0xflux/Sanctum](https://github.com/0xflux/Sanctum) | Rust | 無授權檔 | Rust 寫的 EDR 概念驗證（含驅動），已封存，只供閱讀 |
| [wazuh/wazuh](https://github.com/wazuh/wazuh)、[osquery/osquery](https://github.com/osquery/osquery)、[Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | — | 混合／Apache／AGPL | 偏監控與鑑識，可參考「排程、服務、常駐點」的蒐集方式（對應 `triage-playbook.md` 步驟 2–4） |

## 4. Windows 核心元件（官方範例）

| 專案 | 授權 | 參考重點 |
|---|---|---|
| [microsoft/Windows-driver-samples `filesys/miniFilter/avscan`](https://github.com/microsoft/Windows-driver-samples/tree/main/filesys/miniFilter) | MS-PL | **官方防毒 minifilter 範例**：開檔／關檔時觸發掃描、與使用者層服務溝通。同目錄的 `scanner` 是更簡單的版本 |
| [microsoft/Windows-classic-samples `Samples/AmsiProvider`](https://github.com/microsoft/Windows-classic-samples/tree/main/Samples/AmsiProvider) | MIT | 註冊成 AMSI 提供者，掃描 PowerShell／JScript／VBA 在記憶體中的腳本內容（本案 `.wsf` 這類 JScript 可在這層攔截） |
| [RafWu/RansomWatch](https://github.com/RafWu/RansomWatch) | 無授權檔 | 以 minifilter 偵測勒索軟體的完整範例 |

## 5. 偵測規則與威脅情資

| 專案 | 授權 | 參考重點 |
|---|---|---|
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | DRL 1.1 | 大量 YARA 規則與 IOC，可商用 |
| [YARAHQ/yara-forge](https://github.com/YARAHQ/yara-forge) | GPL-3.0（工具） | 把多個來源的 YARA 規則整理、去重、測品質後打包 |
| [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts) | Elastic 2.0 | Elastic Endpoint 實際使用的行為規則（`behavior/rules/`）與 YARA，含誤判排除寫法，參考價值極高 |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | DRL 1.1 | 跨平台行為規則標準格式，數千條 Windows 規則 |
| [LOLBAS-Project/LOLBAS](https://github.com/LOLBAS-Project/LOLBAS) | GPL-3.0 | 被濫用的系統內建程式清單（MSBuild 在內），P 類規則的來源清單 |
| [SwiftOnSecurity/sysmon-config](https://github.com/SwiftOnSecurity/sysmon-config) | — | 該收哪些事件、哪些是雜訊 |

## 6. 檔案分析輔助

| 專案 | 授權 | 用途 |
|---|---|---|
| [mandiant/capa](https://github.com/mandiant/capa) | Apache-2.0 | 判斷執行檔具備哪些能力（注入、常駐、加密），可當啟發式訊號 |
| [horsicq/Detect-It-Easy](https://github.com/horsicq/Detect-It-Easy) | MIT | 辨識檔案類型、殼、編譯器 |
| [mandiant/flare-floss](https://github.com/mandiant/flare-floss) | Apache-2.0 | 解出混淆字串 |
| [erocarrera/pefile](https://github.com/erocarrera/pefile) | MIT | PE 解析 |
| [mgeeky/msidump](https://github.com/mgeeky/msidump) | 無授權檔 | 分析惡意 MSI（本案第二階段就是 MSI） |

## 7. 測試

| 專案 | 授權 | 用途 |
|---|---|---|
| [redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team) | MIT | 依 ATT&CK 編號的無害攻擊模擬，用來驗證行為規則有沒有觸發（T1127.001 MSBuild、T1053.005 排程等） |
| [elastic/ember](https://github.com/elastic/ember) | AGPL-3.0（程式） | PE 機器學習資料集，已封存 |

## 與本 repo 規則交叉比對的發現

### P1（腳本宿主啟動 MSBuild）有兩個外部來源支持，但 Sigma 版有漏洞
- Sigma `proc_creation_win_msbuild_susp_parent_process.yml`：MSBuild 的父程序不在白名單就告警（等級 medium）。
- Elastic `defense_evasion_msbuild_with_unusual_arguments.toml`：MSBuild 參數異常且不在 Visual Studio 目錄就**直接結束程序**。
- **Sigma 的白名單包含 `cmd.exe`、`python.exe`、`explorer.exe`。** 本案的 `.lnk` → `build.cmd` → MSBuild 這條路徑父程序是 `cmd.exe`，會被 Sigma 漏掉。
  本 repo 的 P2（MSBuild 從非標準位置執行）不看父程序，可以補上這個缺口，**P1 與 P2 都要實作，不能只做 P1**。

### F1（零填充大檔）在 ClamAV 預設值下確實有效
- ClamAV `etc/clamd.conf.sample`：`MaxFileSize` 預設 **100M**，`MaxScanSize` 預設 400M，超過的檔案會被略過。
- 本案三個填充檔是 137–344 MB，在 ClamAV 預設設定下都不會被掃。
- 印證了 F1 的實作建議：自家引擎不能只設大小上限，要取樣判斷是否為填充，去掉填充後掃剩下的部分。

## 建議的技術組合

依授權與成熟度，自製 Windows 防毒的起手組合：

1. **靜態掃描**：YARA-X（BSD-3）嵌入，規則來源＝本 repo `rules/yara/` + signature-base（DRL）。
2. **IOC 比對**：本 repo `iocs/*.json`，格式參考 Loki 的檔名正規式＋分數制。
3. **即時防護**：從 MS-PL 的 `avscan` minifilter 範例起步（開檔時掃描）；腳本內容走 AMSI 提供者。
4. **行為偵測**：ETW 收程序／排程／檔案事件，規則語言參考 Fibratus 與 Elastic，實作 `detection-heuristics.md` 的 P／S／F 規則。
5. **驗證**：Atomic Red Team 跑對應 ATT&CK 技術，確認每條規則能觸發；再拿正常軟體跑一輪看誤判。

ClamAV、Loki、Raspirus、LOLBAS 是 GPL，**讀設計可以，複製程式碼會讓整個產品被迫開源**。
