# Windows 感染排查流程

懷疑中毒時的手動排查步驟，以及排查時遇到、但確認為正常的項目（誤判白名單）。
這份流程也是防毒軟體「掃描範圍」的需求來源：手動要查的地方，引擎都要能自動查。

## 原則

- 先**唯讀**蒐證，確認範圍後再一次清除。邊查邊刪會讓病毒察覺並換位置，也會丟失時間軸證據。
- 以**感染時間點**為軸心：找出第一個惡意檔案的時間，往後所有新增的檔案、排程、服務都是嫌疑。
- 檔案的 mtime 可以偽造，**目錄的 mtime** 比較難偽造（建立子項目時系統會更新）。兩者不一致本身就是證據。
- 不要執行可疑檔案，也不要用直譯器在可疑目錄裡跑東西（目錄裡可能有同名模組被載入）。

## 步驟

### 1. 檢查誘餌本身
- 列出完整目錄結構與每個檔案的大小、時間。
- 對 exe/dll 計算 SHA-256。
- 用 `xxd`/`head -c` 看檔頭：是否為全零填充、是否為已知格式（`MZ`、`RPA-3.0`、`PK`）。
- 讀取可讀的文字檔（log、設定、腳本），只讀不執行。
- 與同套件的「正常版本」比對（本案 `setup.py` 與 `hypnoticthrow.py` 只差一行）。不用解壓也能比：zip 中央目錄記有每個檔案的 CRC32 與大小，對解壓出來的檔案算 CRC32 就能逐檔比對。
- 看下載來源：`Get-Content <檔案> -Stream Zone.Identifier` 的 `HostUrl` 記錄下載網址（只記錄，不要連）。
- 公開沙盒「沒看到異常」不代表無害：本案載入器偵測到虛擬機就直接結束。以雜湊查既有報告時，要比較多份執行結果。

### 2. 自動啟動位置
```
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run
reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell
reg query "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" /s /v Debugger
```
啟動資料夾：
- `%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup`
- `%ProgramData%\Microsoft\Windows\Start Menu\Programs\StartUp`

### 3. 排程
```
schtasks /query /fo CSV /v
```
排除 `\Microsoft\` 路徑後逐一檢查動作。重點：`wscript`/`cscript`/`mshta`/`powershell -enc`、指向使用者目錄的執行檔、名稱模仿系統元件但不在 `\Microsoft\` 底下。

### 4. 服務與驅動
```
reg query HKLM\SYSTEM\CurrentControlSet\Services /s /v ImagePath
```
篩選 ImagePath 在 `AppData`、`ProgramData`、`Users\Public`、`Temp` 或經由腳本宿主執行的項目。

### 5. 執行中程序與網路
```
tasklist /fo csv
netstat -ano
```
- 對外連線要以**遠端位址欄**篩選私有網段，不要對整行做 grep（本機 IP 也是 `192.168.x`，會把全部連線濾掉）。
- 對每個可疑 PID 查程序名、父程序、命令列（需要 PowerShell `Get-CimInstance Win32_Process` 或管理員權限）。

### 6. 新增檔案掃描
在使用者目錄、`ProgramData`、`Users\Public` 搜尋感染時間點之後新增的可執行內容：
`exe dll bat cmd ps1 vbs js jse wsf hta lnk msi scr a3x au3`，加上本案特有的 `resx csproj`。
- 排除大量正常雜訊：瀏覽器快取、`node_modules`、套件管理器快取、工具自己的暫存目錄。
- **輸出不要用 `head` 截斷**。本案第一次掃描的前 60 行全被 Razer 安裝程式的 DLL 佔滿，差點漏掉後面的結果。先寫到檔案，再看總數。

### 7. 竊密木馬常見目標
- Discord：`%LOCALAPPDATA%\Discord\app-*\modules\discord_desktop_core-*\discord_desktop_core\index.js`，正常內容只有一行 `module.exports = require('./core.asar');`。
- 瀏覽器擴充功能：`%LOCALAPPDATA%\{Google\Chrome,Microsoft\Edge}\User Data\*\Extensions\` 近期新增的資料夾，讀 `manifest.json` 和 `_locales` 確認身分與 `update_url`。
- 明文憑證：專案 `.env`、`~/.aws`、`~/.ssh`、git credential、各 CLI 的 token 檔。這些檔案無法判斷有沒有被讀取，只能視同外洩。

### 8. 需要管理員權限的項目（一般權限查不到）
- WMI 事件訂閱（`root\subscription` 的 `__EventFilter`、`__EventConsumer`、`__FilterToConsumerBinding`）
- Defender 排除清單（`HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`）
- 修改過 DACL 的惡意程序結束
- `netstat -b`（直接顯示程序映像）

### 9. 清除與複查
1. 結束程序（先腳本宿主，再 payload）。
2. 刪除排程、服務、登錄項。
3. 刪除檔案（注意唯讀屬性）。
4. 從步驟 2 開始重跑一次全部檢查，並確認清除後沒有新的落地檔（病毒可能有看門狗會重建）。
5. 輪換所有可能外洩的憑證。順序：Email 與瀏覽器同步帳號（可重設其他帳號）→ 金融支付 → 已被盜用的帳號 → 開發與雲端（撤銷 token、SSH key）→ 電信（防補發 SIM）→ 其他。每個網站都要「登出所有裝置」，被竊的 Cookie 才會失效。
   - 整理清單時，用瀏覽器匯出的密碼 CSV 只輸出網域，並以雜湊分組找出重複使用的密碼，不要把密碼本身印出來；用完立刻刪除 CSV。

## 誤判白名單（實際排查時確認為正常）

| 項目 | 看起來可疑的原因 | 判定依據 |
|---|---|---|
| `HKCU\...\Run\BingWallpaperDaemon` → `%TEMP%\bwp<GUID>\UnInstDaemon.exe` | Run 機碼指向 Temp 下的 exe | Microsoft Bing Wallpaper 的正常設計，搭配排程 `BingWallpaper_DailyCheck_<SID>` |
| `%ProgramData%\CPUID Software\sdk\<隨機檔名>`（多個 43,184 bytes 檔案） | 隨機檔名、無副檔名、註冊成驅動服務 `cpuz165` | CPU-Z SDK 驅動，每次被硬體監控軟體（Razer Cortex 等）載入時複製一份；所有副本 SHA-256 相同，且數月來持續出現 |
| 服務 `EagleX64` → `%TEMP%\EagleX64.sys` | 驅動放在 Temp | 遊戲防作弊驅動的殘留，服務已停止、檔案已不存在 |
| 服務 `BlackCat1` → `%ProgramData%\Nexon\NGS\BlackCat1.sys` | 驅動放在 ProgramData | Nexon Game Security |
| `%ProgramData%\Razer\Installer\App\*.dll`（大量 `api-ms-win-*`） | 大量 DLL 同時新增 | Razer 更新程式，在開機自動啟動時一起更新 |
| `%LOCALAPPDATA%\Temp\sqlite-*-sqlitejdbc.dll` | Temp 下大量 DLL | Java sqlite-jdbc 每次啟動解壓一份原生函式庫 |
| Discord `.lnk` 在近期被修改 | 捷徑異動 | Discord 更新時重建捷徑，目標仍是官方 `Discord.exe` |
| 多個 `python.exe` 程序 | 數量多 | 使用者自己的開發與測試程式。判斷方式：檔案建立時間早於感染時間點、命令列指向使用者專案 |
| `LockApp.exe` 對外連線 | 鎖定畫面程式連網 | Windows Spotlight 下載鎖定畫面圖片 |
| 遊戲防作弊保護的程序無法結束 | 符合規則 P5 | Riot Vanguard 等，需白名單 |
| `%TEMP%\pytest-of-<user>\pytest-<n>\*\sparse.img`（256 MB） | 符合 F1 與 YARA 零填充規則 | 使用者自己的 pytest 測試建立的稀疏檔，路徑在 pytest 暫存目錄下 |
| `%LOCALAPPDATA%\LineCall\Data\sound\`（3 個檔案全唯讀） | 符合 S6 | LINE 通話的音效檔，安裝時就是唯讀 |
| `%LOCALAPPDATA%\LINE\bin\<版本>\dbghelp.dll` 未簽章 | 使用者目錄下未簽章 DLL | LINE 隨附，時間早於感染時間點 |
| `%LOCALAPPDATA%\ms-playwright\chromium*\` 大量未簽章 exe/dll | 使用者目錄下大量未簽章執行檔 | Playwright 下載的測試用 Chromium |
| `%TEMP%\<GUID>.tmp.js`、`%APPDATA%\Riot Client\electron-log-preload.js` | 暫存目錄下的 .js | Riot Client（Electron）啟動時寫入，同一分鐘產生 |
| `%TEMP%\tmp-<數字>-<12 碼>\` 目錄 | 與本案落地目錄同格式 | Node.js `tmp` 套件的標準命名，Electron／Node 程式都會產生；要看內容（隨機名 exe + 後綴 DLL、ZoneId=0）才能判斷 |
