# 行為偵測規則

從實際案例整理、可以寫進防毒引擎的偵測邏輯。每條都標明來源案例、訊號強度和已知的誤判。
靜態特徵碼見 `rules/yara/`，IOC 見 `iocs/`。

強度定義：
- **高**：單獨命中即可判定惡意或直接攔截。
- **中**：單獨命中應警告；與其他規則同時命中時升級成高。
- **低**：只當評分加權，不單獨告警。

## 程序行為

### P1. 腳本宿主啟動 MSBuild — 高
- 條件：`MSBuild.exe` 的父程序是 `wscript.exe`、`cscript.exe`、`mshta.exe`、`rundll32.exe`、`regsvr32.exe` 或 Office 程式。
- 來源：[renpy-fake-game-msbuild-loader](case-studies/renpy-fake-game-msbuild-loader.md)
- 誤判：幾乎沒有。正常建置由 `devenv.exe`、`dotnet.exe`、`cmd.exe`/`pwsh.exe`（開發者手動）、CI agent 啟動。

### P2. MSBuild 從非標準位置執行 — 高
- 條件：`MSBuild.exe` 映像路徑不在下列位置：
  - `%WINDIR%\Microsoft.NET\Framework{,64}\v*\`
  - `%ProgramFiles%\Microsoft Visual Studio\`、`%ProgramFiles(x86)%\Microsoft Visual Studio\`
  - `%ProgramFiles%\dotnet\sdk\`
  - 已知的 Build Tools 安裝路徑
- 特別是 `%LOCALAPPDATA%`、`%APPDATA%`、`%TEMP%` 底下。
- 誤判：可攜式建置工具、某些 CI 快取目錄。需要白名單機制。

### P3. MSBuild 啟用屬性函式 — 中
- 條件：`MSBuild.exe` 程序的環境變數含 `MSBUILDENABLEALLPROPERTYFUNCTIONS=1`。
- 意義：允許 csproj 呼叫任意 .NET 靜態方法，等同任意程式碼執行。
- 誤判：極少數進階建置腳本會用。與 P1 或 P2 同時命中時升級成高。

### P4. MSBuild 對外連線且長時間存活 — 中
- 條件：`MSBuild.exe` 存活 > 5 分鐘，且有對外 TCP 連線（非 NuGet、非公司內網）。
- 本案：兩個程序常駐，記憶體 300–420 MB，對 Cloudflare IP 保持 443 連線。
- 誤判：NuGet restore（短暫且連 `api.nuget.org`）。

### P5. 使用者無法結束自己的程序 — 高
- 條件：以程序擁有者身分呼叫 `OpenProcess(PROCESS_TERMINATE)` 回傳 `ACCESS_DENIED`，但該程序不是受保護程序（PPL）也不是服務。
- 意義：惡意程式修改了自己的程序 DACL 以抗拒清除。
- 實作：防毒端可定期對使用者層級的程序做存取測試，或在清除失敗時回報這個訊號。
- 誤判：部分遊戲防作弊會保護遊戲程序（需白名單：Vanguard、EAC、BattlEye 保護的遊戲）。

### P6. 程序在 %TEMP% 下放出與系統 DLL 同名的檔案 — 中
- 條件：在 `%TEMP%` 底下建立名稱與 `%WINDIR%\System32` 已存在的 DLL 相同的檔案（如 `wmp.dll`、`ieframe.dll`）。
- 本案：`%TEMP%\MSBuild_<8 位 hex>\wmp.dll`。
- 誤判：部分安裝程式會解壓執行期 DLL（`msvcp140.dll`、`vcruntime140.dll`、`api-ms-win-*.dll`）到暫存目錄。白名單應排除 CRT 類 DLL，只針對不會被重新散布的系統元件（`wmp.dll`、`ieframe.dll`、`shell32.dll`、`ntdll.dll` 等）。

### P7. forfiles 間接啟動暫存目錄裡的程式 — 高
- 條件：`forfiles.exe` 的命令列含 `/c "cmd /c call @path"`（或 `ren @file … & call …`），且 `/p` 指向 `%TEMP%` 底下的新目錄；父程序是 `pythonw.exe`／`python.exe`／Ren'Py 遊戲執行檔時直接判高。
- 意義：用 forfiles 當跳板，讓第二層的父程序變成系統程式（T1202）。
- 來源：[renpy-fake-game-msbuild-loader](case-studies/renpy-fake-game-msbuild-loader.md)（第二次取樣載入器腳本的靜態分析，兩種命令列寫法都出自腳本；執行時的程序樹未觀察）
- 誤判：少見。forfiles 的正常用途是批次清理舊檔，`/c` 通常是 `del`、`echo`，不會 `call` 暫存目錄裡的執行檔。

## 常駐

### S1. 排程執行 wscript/cscript + 使用者目錄腳本 — 高
- 條件：排程動作的執行檔是 `wscript.exe`/`cscript.exe`/`mshta.exe`，參數指向 `%LOCALAPPDATA%`、`%APPDATA%`、`%TEMP%` 下的 `.wsf`/`.js`/`.vbs`/`.hta`。
- 本案：`\IndexSyncAgent`、`\NetHost`，名稱刻意模仿系統服務。
- 誤判：少見。部分企業登入腳本會用，但通常放在 NETLOGON 或 Program Files。

### S2. 冒充系統快取目錄的專案檔 — 高
- 條件：在下列目錄的子資料夾中出現 `.csproj`、`.wsf`、`.sln` 或 `MSBuild.exe`：
  - `%LOCALAPPDATA%\Microsoft\Windows\Caches\`
  - `%LOCALAPPDATA%\Microsoft\Windows\INetCache\`
  - `%LOCALAPPDATA%\Microsoft\Windows\WebCache\`
  - `%APPDATA%\Microsoft\Protect\`
- 意義：這些目錄的正常內容是 `.db`、快取資料、DPAPI 金鑰，絕不會有建置專案。
- 誤判：無已知。

### S3. 同一份常駐包多處複製 — 中
- 條件：短時間（< 2 分鐘）內在 ≥ 3 個不同目錄建立相同結構的資料夾（相同的檔名集合、相同大小的大檔）。
- 本案：7 份副本在 2 秒內建立。
- 實作：對新建目錄計算「檔名集合 + 大檔大小」指紋，在時間窗內統計重複次數。

### S4. Timestomp：目錄新、檔案舊 — 中
- 條件：目錄建立時間在最近 N 分鐘內，但內部檔案的修改時間全都早於目錄建立時間數週到數月，且彼此分散。
- 本案：`%LOCALAPPDATA%\Renesas\Electronics Driver Service\` 目錄 17:02 建立，內部檔案時間散落在過去 12 個月。
- 補強：NTFS 的 `$STANDARD_INFORMATION` 與 `$FILE_NAME` 時間戳不一致是更強的訊號（需要讀 MFT）。
- 誤判：從壓縮檔解壓會保留原始時間（但通常時間集中、不會散落）、`robocopy /COPY:T`。

### S5. 在 %LOCALAPPDATA% 冒充硬體廠商名稱 — 低
- 條件：新建立 `%LOCALAPPDATA%\Intel\`、`Renesas\`、`Realtek\`、`NVIDIA\`、`AMD\` 底下的子目錄，且內容不是該廠商的已簽章檔案。
- 誤判：真的廠商軟體也會用這些目錄。必須搭配簽章檢查。

### S6. 常駐包全部設成唯讀 — 低
- 條件：新建目錄內所有檔案都有 `FILE_ATTRIBUTE_READONLY`。
- 意義：防止使用者或清理工具輕易刪除或覆寫。

## 檔案與套件

### F1. 零填充大檔 — 中
- 條件：檔案 > 50 MB，在開頭、1 MB、中間位置取樣都是全零。
- 意義：故意超過防毒的單檔掃描上限（Binary Padding，T1027.001）。
- 實作：**不要因為檔案大就跳過**。應改為取樣檢查，若主要內容是零填充，就去掉填充後掃描剩餘部分，並把「有填充」本身當作訊號。
- 誤判：虛擬磁碟（`.vhdx`、`.vmdk`）、預先配置的資料庫檔、稀疏檔。可用副檔名和簽章白名單排除。

### F2. Ren'Py 遊戲套件異常 — 中
正常的 Ren'Py 發布結構是：`<Game>.exe`、`<Game>.py`、`<Game>.sh`、`game/`、`lib/`、`renpy/`。以下任一條都是異常：
- 根目錄多出 `Setup.exe` 和 `setup.py`（Ren'Py 遊戲不需要安裝）。
- 存在 `data/` 目錄，內含 `.rpa` 以外的隨機名稱大檔，或隱藏的點開頭小檔（如 `.xJI`、`.Fsf`：約 380 bytes、全是 Base64 字元）。Ren'Py 會把 `data/` 當遊戲目錄候選，所以裡面的 `.rpa` 會被當成遊戲腳本載入。
- `lib/` 底下出現 `.bin` 大檔（正常只有各平台的子目錄）。
- `renpy/*.py` 的修改時間與 `renpy/LICENSE.txt` 不同批，而與 `Setup.exe` 同批。
- `script_version.txt` 不是純文字。

### F3. DLL 側載組合 — 中
- 條件：`%TEMP%` 的新目錄中有一支隨機名稱的 exe 搭配大量第三方 DLL，其中一個 DLL 名稱是已知 DLL 名稱加上隨機後綴（如 `MovaviTracker` + `eow5`、`libapr_tsvn32` + `zedasimo`）。
- 本案兩次取樣：Movavi（exe 45 KB）、TortoiseSVN（exe 404 KB），偽裝對象會換，宿主 exe 不一定小。
- **加後綴的不一定是惡意的那個**：Movavi 組是加後綴的 DLL 惡意；TortoiseSVN 組疑似 DLL 代理，惡意 DLL 佔用原名（3.1 MB，大小異常），加後綴的是改名藏起來的原版（未驗證）。命中時要把整組（宿主 exe + 同目錄 DLL）一起處理，不能只隔離加後綴的檔案。
- 實作：維護常見側載宿主（合法簽章 exe）與其預期 DLL 清單；比對時發現多出的、未簽章的 DLL，或同名 DLL 大小與已知版本差距過大就標記。
- 誤判：`tmp-<數字>-<12 碼>` 是 Node.js `tmp` 套件的標準命名，Electron／Node 程式也會產生同格式目錄。**只看目錄名不能判黑**，要搭配「隨機名 exe + 後綴 DLL」或 F5、P7。

### F4. 暫存目錄出現同前綴的 MSI — 低
- 條件：`%TEMP%\<prefix><rand>\<prefix><rand>.msi`，目錄與檔名共用前綴。
- 本案前綴：`mamfxq`。前綴可能每次不同，規則應比對「目錄名與檔名的共同前綴長度 ≥ 5」這個模式，而不是寫死字串。

### F5. 落地檔偽造 ZoneId=0 — 高
- 條件：檔案帶 `:Zone.Identifier` 替代資料串流，內容 `ZoneId=0`（本機電腦），尤其整個新目錄的檔案都有。
- 意義：從網路下載的檔案是 `ZoneId=3`；真正的本機檔案根本沒有這個串流。主動寫 `ZoneId=0` 只有一個目的：把下載來的檔案偽裝成本機檔案，繞過 Mark-of-the-Web 與 SmartScreen（T1553.005）。
- 本案：載入器解出第二層時，對每個檔案都寫 `ZoneId=0`（第二次取樣載入器腳本的靜態分析，落地檔未實際觀察）。
- 實作：`scan/files.rs` 直接開啟 `<檔案>:Zone.Identifier` 讀取；只檢查可執行內容。
- 誤判：極少。少數解壓工具會傳播來源 zip 的 Zone 資訊，但寫的是 3，不會是 0。

### F6. Ren'Py 腳本封包含系統操作程式碼 — 高
- 條件：`.rpa` 內的 `.rpyc`（zlib 壓縮的 pickle）解壓後，字串常數同時出現下列兩組以上：`subprocess`／`forfiles.exe`、`Zone.Identifier`、`HARDWARE\DESCRIPTION\System\BIOS`、`requests.get`、對 `data/` 點開頭檔案做 Base64 + XOR。
- 意義：正常的視覺小說腳本只處理畫面、對話、存檔，不會啟動外部程式、讀 BIOS、改 ADS。
- 本案：第二次取樣的 `data/libwin.rpa` → `script.rpyc` 全部符合。第一次取樣的腳本沒有解開。
- 實作（`scan/renpy.rs`）：**不可以用 pickle 還原 `.rpyc`**（還原本身就能執行任意程式碼）。在 `.rpa`／`.rpyc` 裡找腳本標頭 `RENPY RPC2`，只解 zlib，再直接比對字串；pickle 裡的字串是連續的 UTF-8，不必解讀 opcode。YARA 直接比對 `.rpa` 看不到這些字串，因為內容是壓縮的。
- 強度：命中兩組以上，且至少一組是載入器才會用到的（`Zone.Identifier`、BIOS 機碼、`forfiles`）才判高；只有 `subprocess`、連網、解碼隱藏檔這類一般功能時判中，因為正版遊戲可能自己檢查更新。同一個腳本內才合併計算。
- 限制：沒有 `RENPY RPC2` 標頭的舊格式、超過 512 MB 的封包不檢查。每個區塊最多解開 16 MB、每個檔案最多看 10 萬個腳本；超過時沒看完，列為中。
- 誤判：Ren'Py 引擎自帶的 `renpy/` 原始碼會用 `subprocess`、`ctypes`（文字轉語音、DPI），但那些是 `.py`，不在遊戲的 `.rpa` 裡。引擎的更新程式 `renpy/common/00updater.rpyc` 同時用到 `subprocess` 與 `requests.get`，所以 `renpy\common\` 底下只有一般功能時不列。

## 網路

### N1. 子網域是 MAC 位址的回報請求 — 中
- 條件：DNS 查詢或 HTTPS SNI 的最左層標籤正好是 12 碼小寫十六進位，且等於本機某張網卡的 MAC 位址。
- 本案：`https://<MAC>.pingstatus.click/?id=…&data[hash]=…`，由 Ren'Py 程序（`pythonw.exe`）發出；`<MAC>` 以 `:012x` 格式化，固定 12 碼小寫、不足補零。`pingstatus.click` 本身列在 IOC，命中即為高。來源是第二次取樣載入器腳本的靜態分析，網路流量未實際觀察。
- 誤判：少數裝置管理、授權服務會用硬體 ID 當子網域，但不會由遊戲程序發出。

## 評分範例

本案若以上述規則評分，最早可攔截的時間點：

| 時間 | 觸發規則 | 累計判定 |
|---|---|---|
| 解壓縮誘餌套件 | F1（×3）、F2、F6 | F1、F2 + F2-data 即可到高；F6 單條即高 |
| 16:50:53 | F3 | 中 + 中 → 高：可在側載階段攔截 |
| 第二層落地（依第二次取樣的載入器腳本推定，第一次感染未觀察） | P7、F5、N1 | P7、F5 單條即高 |
| 17:02:57 | F4 | — |
| 17:02:58 | S4、S5、S6、S3 | 高 |
| 17:04:03 | S1、S2 | 高（單條即可） |
| 17:04+ | P1、P2、P3 | 高（單條即可） |
| 執行期 | P4、P5、P6 | 高 |

理想的攔截點在**解壓縮時（F1 + F2 + F6）**，也就是使用者還沒執行之前。

掃描器目前實作的規則列在 README「檢查範圍」；P7、N1 尚未實作，表中涉及它們的判定是規則實作後的預期。

這個載入器在虛擬機裡會直接結束（BIOS 字串比對），所以公開沙盒「沒看到異常」不能當成無害的證據；靜態規則（F2、F6、已知雜湊）不受影響。
