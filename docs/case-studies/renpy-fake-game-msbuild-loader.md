# 案例：偽裝 Ren'Py 遊戲的 MSBuild 載入器

一個偽裝成 Ren'Py 視覺小說遊戲（`hypnoticthrow-1.0-pc`）的惡意套件，實機感染後完整觀察到的攻擊鏈。
IOC 機器可讀版見 [`iocs/renpy-fake-game-msbuild-loader.json`](../../iocs/renpy-fake-game-msbuild-loader.json)，
偵測規則見 [`rules/yara/renpy_msbuild_loader.yar`](../../rules/yara/renpy_msbuild_loader.yar) 與 [`detection-heuristics.md`](../detection-heuristics.md)。

> **家族歸屬未驗證。** 手法與公開報告中「假 Ren'Py 遊戲散布竊密木馬」的模式相符，但 payload 沒有解開，無法確定最終是哪個家族（Lumma、ACR 等都只是推測）。

## 攻擊鏈總覽

```
Setup.exe (偽 Ren'Py 啟動器)
  └─ 載入 data/libwin.rpa → 用 data/.xJI 解 data/ZbVgesiLAObX.uW
       └─ %TEMP%\tmp-<n>-<rand>\  (合法簽章程式 + DLL 側載)
            dtHcKLON4.exe + MovaviTrackereow5.dll
              └─ 下載 2 個 .msi 到 %TEMP%\mamfxq<rand>\
                   └─ 在 7 個路徑放置「假 .NET 專案」常駐包
                        └─ 排程 IndexSyncAgent / NetHost
                             └─ wscript.exe //B <name>.wsf
                                  └─ MSBuild.exe <name>.csproj  (inline task 執行 Resources.resx 中的 payload)
                                       ├─ 放出 %TEMP%\MSBuild_<hex>\wmp.dll / ieframe.dll
                                       └─ HTTPS C2 → 172.67.156.72:443
```

## 時間軸（感染當日，本機時間）

| 時間 | 事件 | 證據 |
|---|---|---|
| 16:50:53 | 執行 `Setup.exe`；`%TEMP%\tmp-29521-vltFvYtrT7z4\` 落地（假 Movavi 側載組） | 目錄 mtime |
| 16:50:56 | `%LOCALAPPDATA%\Movavi\Logs\MovaviStatistics\` 建立（側載程式副產物） | 目錄 mtime |
| 17:02:57–58 | 兩個 `.msi` 落地於 `%TEMP%\mamfxq*\` | 檔案 mtime |
| 17:02:58–59 | `Renesas\Electronics Driver Service`、`Intel\Driver Support Assistant` 常駐包，**檔案時間被偽造**成數月前 | 目錄 mtime vs 檔案 mtime 不一致 |
| 17:04:03 | 其餘 5 份常駐包 + 排程建立 | 目錄 mtime |
| 17:04:27 / 17:05:26 | MSBuild 放出 `wmp.dll`、`ieframe.dll` | 檔案 mtime |
| 17:07 | 遊戲本體 `hypnoticthrow.exe` 啟動失敗（`Could not load from archive config_calls.rpyc`），與感染無關 | `log.txt` |
| 持續 | MSBuild 兩個程序常駐（309 MB / 419 MB），對 `172.67.156.72:443` 保持連線 | `tasklist`、`netstat` |

## 各階段細節

### 1. 誘餌套件結構

```
hypnoticthrow-1.0-pc-o/
├── Setup.exe            ← 惡意，104,448 bytes，mtime 與被改的 renpy/*.py 同批
├── setup.py             ← 與正常的 hypnoticthrow.py 只差版權年份一行
├── hypnoticthrow.exe    ← 正常遊戲啟動器
├── renpy/               ← 51 個 .py mtime 同批（被替換過的引擎）
├── data/                ← 正常 Ren'Py 遊戲沒有這個目錄
│   ├── .xJI                     388 bytes，Base64，解密金鑰／設定
│   ├── ZbVgesiLAObX.uW          24.9 MB，加密 payload（隨機檔名 + 隨機副檔名）
│   ├── libwin.rpa               146 KB，RPA-3.0 封包，內含惡意腳本
│   ├── libpython.rpmc           339 MB，全零填充
│   ├── script_version.txt       開頭是 "(8, 1, 3)" 但後面接二進位亂碼
│   └── cache/, gui/             從正常遊戲複製來的偽裝素材
├── lib/
│   ├── python_x64.bin           344 MB，全零填充
│   └── python_x86.bin           137 MB，全零填充
└── game/                ← 真正的遊戲內容（Patch*.rpa 等）
```

可偵測特徵：
- **二進位填充（Binary Padding）**：三個 137–344 MB 的檔案，開頭全是 `0x00`。目的是超過防毒的單檔大小上限而被略過。
- **雙啟動器**：同一目錄出現 `Setup.exe` + `setup.py`，以及與遊戲同名的 `.exe` + `.py`；兩支 `.py` 內容幾乎相同。
- `data/` 目錄混合「隨機名稱 + 非標準副檔名的大檔」與「RPA 封包」。
- `script_version.txt` 應是短純文字，這裡夾帶了二進位資料。

### 2. 第一階段：DLL 側載

`%TEMP%\tmp-29521-vltFvYtrT7z4\` 內含一支隨機名稱的小 exe（`dtHcKLON4.exe`，45 KB）與一整套 Movavi／Qt／MSVC 執行期 DLL。
惡意部分在 `MovaviTrackereow5.dll`（正常的 Movavi 套件只有 `MovaviTracker.dll`，多出的 `eow5` 後綴是異常點）。

### 3. 第二階段：MSI 投遞

`%TEMP%\mamfxq<12 碼隨機>\mamfxq<12 碼隨機>.msi`，兩個約 7 MB。兩個目錄和檔名都共用 `mamfxq` 前綴。
是否透過 `msiexec` 安裝**未驗證**（沒有拿到程序樹），但常駐包在 MSI 落地後 1 秒內出現。

### 4. 常駐：假 .NET 專案 + MSBuild

7 個位置，每個都是一套看起來像開源 .NET 專案的資料夾：

| 路徑 | 專案名 | 備註 |
|---|---|---|
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\MicrosoftIdentityModelAbstractions\` | MicrosoftIdentityModelAbstractions | 排程 `IndexSyncAgent` |
| `%LOCALAPPDATA%\Microsoft\Windows\Caches\DataExportRunner\` | DataExportRunner | 排程 `NetHost` |
| `%LOCALAPPDATA%\Microsoft\Windows\INetCache\MicrosoftIdentityModelAbstractions\` | 同上 | 備份 |
| `%LOCALAPPDATA%\Microsoft\Windows\INetCache\DataExportRunner\` | 同上 | 備份 |
| `%LOCALAPPDATA%\Microsoft\Windows\WebCache\MicrosoftIdentityModelAbstractions\` | 同上 | 備份 |
| `%APPDATA%\Microsoft\Protect\DataExportRunner\` | 同上 | 備份（藏在 DPAPI 目錄旁） |
| `%LOCALAPPDATA%\Renesas\Electronics Driver Service\` | MicrosoftIdentityModelAbstractions | 備份，時間偽造 |
| `%LOCALAPPDATA%\Intel\Driver Support Assistant\` | DataExportRunner | 備份，時間偽造 |

每份的檔案清單（以 MicrosoftIdentityModelAbstractions 為例）：

```
.gitattributes .gitignore .gitkeep AssemblyInfo.cs CHANGELOG.md CONTRIBUTORS
Directory.Build.props LICENSE README.md app.config build.cmd filelist
MSBuild.exe                    ← 隨包附帶的 MSBuild 4.0（約 252–256 KB）
<Name>.csproj / .csproj.user / .sln / .Common.props / .Compile.targets
<Name>.wsf                     ← 排程實際執行的啟動器
<Name>.lnk                     ← %ComSpec% /c "build.cmd"，圖示借用 imageres.dll,76
Resources.resx                 ← 16–17 MB，加密 payload
```

特徵：
- 所有檔案設成**唯讀**。
- 有 `filelist` 自我描述檔案清單（列出 `global.json`、`packages.config`，實際卻不存在）。
- `app.config` 有 `DQ:Owner = "Pipeyard Analytics"` 與 `<resCache>` 區段內 `Text3xf1..4` 這種無意義的鍵值，可能是解密參數。
- 兩份 `MSBuild.exe` 雜湊不同（見 IOC），沒有驗證是否為微軟簽章原檔。

`.wsf` 啟動器（JScript）的行為：
1. 設定環境變數 `MSBUILDENABLEALLPROPERTYFUNCTIONS=1`（允許 csproj 呼叫任意 .NET 方法）、`MSBUILDDISABLENODEREUSE=1`。
2. 把 csproj 路徑放進隨機名稱的環境變數（`_astz`、`_lame`）。
3. 優先使用同目錄的 `MSBuild.exe`，找不到才退回 `%WINDIR%\Microsoft.NET\Framework{,64}\v4.0.30319\MSBuild.exe`。
4. `sh.Run(cmd, 0, true)`：隱藏視窗、同步等待。

`build.cmd` 把敏感字串拆開拼接（`"MSBUILDENABLEALLPROPERTY" + "FUNCTIONS"`、`"MS" + "Build.exe"`）以躲字串比對。

### 5. 執行期

- 兩個 `MSBuild.exe` 由 wscript 拉起，記憶體 300–420 MB。
- **一般使用者權限下 `taskkill /F` 回報「存取被拒」**：程序 DACL 被改過（具體機制未驗證），需管理員權限才能結束。
- `tasklist /m` 無法列出其模組。
- 在 `%TEMP%\MSBuild_<4 位 hex>\` 放出與系統 DLL 同名的大檔（`wmp.dll` 10.6 MB、`ieframe.dll` 6.3 MB）。
- C2：`172.67.156.72:443`（Cloudflare 共用 IP，**只能當低信心指標**，不可單獨封鎖判黑）。

### 6. 推測但未觀察到的行為

依此類載入器的慣例，最終 payload 很可能是竊密木馬（瀏覽器密碼／Cookie、Discord token、加密錢包、`.env` 等明文金鑰）。本案中：
- Discord `discord_desktop_core/index.js` **沒有**被注入（42 bytes 原版）。
- 沒有發現新增瀏覽器擴充功能、Run 機碼、啟動資料夾項目、服務、IFEO。
- 沒能檢查：WMI 事件訂閱、Defender 排除清單（需管理員）。

## MITRE ATT&CK 對照

| 技術 | ID | 本案表現 |
|---|---|---|
| User Execution: Malicious File | T1204.002 | 使用者執行 `Setup.exe` |
| Binary Padding | T1027.001 | 三個數百 MB 全零檔 |
| Obfuscated Files or Information | T1027 | 加密 payload + 外部金鑰檔；`build.cmd` 字串拆分 |
| DLL Side-Loading | T1574.002 | Movavi 程式載入 `MovaviTrackereow5.dll` |
| Trusted Developer Utilities: MSBuild | T1127.001 | MSBuild 執行惡意 csproj |
| Command and Scripting Interpreter: JavaScript | T1059.007 | `.wsf` JScript 啟動器 |
| Scheduled Task | T1053.005 | `IndexSyncAgent`、`NetHost` |
| Masquerading: Match Legitimate Name or Location | T1036.005 | `Microsoft\Windows\Caches`、`Intel`、`Renesas`、`wmp.dll`、`ieframe.dll` |
| Timestomp | T1070.006 | Renesas / Intel 副本 |
| Application Layer Protocol: Web | T1071.001 | HTTPS 到 Cloudflare 後的 C2 |
| Credentials from Web Browsers | T1555.003 | 推測，未觀察到 |

## 清除步驟（已實際驗證有效）

1. 結束 wscript（一般權限即可）與 MSBuild（**需管理員**）。
2. `schtasks /delete /tn IndexSyncAgent /f`、`schtasks /delete /tn NetHost /f`。
3. 刪除上表 8 個常駐目錄、`%LOCALAPPDATA%\Movavi`、`%TEMP%` 下的 `tmp-*`、`MSBuild_*`、`mamfxq*`（需先去掉唯讀屬性，`Remove-Item -Force` 可處理）。
4. 刪除誘餌套件與其來源壓縮檔。
5. 複查：程序、連線、排程、上述路徑、全使用者目錄近期新增執行檔，皆無殘留。
6. 視同所有本機明文憑證外洩，全部輪換。

## 從這個案例學到的偵測重點

詳見 [`detection-heuristics.md`](../detection-heuristics.md)。最有價值的幾條：

1. **wscript/cscript → MSBuild.exe** 的父子關係幾乎沒有正當用途。
2. **MSBuild.exe 不在 `Microsoft.NET\Framework*` 或 Visual Studio 目錄下執行**。
3. **排程的動作是 `wscript.exe ... .wsf`** 且 .wsf 位於 `%LOCALAPPDATA%`。
4. **大檔開頭全零**（> 50 MB 且前 1 MB 全為 0x00）出現在剛解壓的軟體目錄。
5. **目錄 mtime 新、內部檔案 mtime 舊**（timestomp），尤其在 `%LOCALAPPDATA%` 下冒充硬體廠商名稱。
6. **一般使用者無法結束自己帳號下的程序**本身就是強烈的惡意訊號。
