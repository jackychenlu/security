# security

防毒軟體開發用的威脅情資、偵測規則與排查流程。內容來自實機感染案例的分析。

## 目錄

| 路徑 | 內容 |
|---|---|
| [`docs/case-studies/`](docs/case-studies/) | 個別惡意程式案例：攻擊鏈、時間軸、ATT&CK 對照、清除步驟 |
| [`docs/detection-heuristics.md`](docs/detection-heuristics.md) | 行為偵測規則（程序、常駐、檔案），含訊號強度與已知誤判 |
| [`docs/triage-playbook.md`](docs/triage-playbook.md) | 手動排查流程，以及排查時確認為正常的誤判白名單 |
| [`docs/open-source-references.md`](docs/open-source-references.md) | 可參考的開源防毒／偵測專案，依角色分類並標明授權 |
| [`iocs/`](iocs/) | 機器可讀的 IOC（JSON）：雜湊、路徑、路徑正規式、排程、網路 |
| [`rules/yara/`](rules/yara/) | YARA 靜態規則 |

## 案例

- [偽裝 Ren'Py 遊戲的 MSBuild 載入器](docs/case-studies/renpy-fake-game-msbuild-loader.md)：DLL 側載 → MSI → 7 份假 .NET 專案 + MSBuild 常駐，使用二進位填充躲避掃描、timestomp、程序防結束。

## 新增案例的慣例

1. 案例分析寫在 `docs/case-studies/<描述性名稱>.md`。
2. IOC 寫在 `iocs/<同名>.json`，欄位沿用現有檔案。
3. 靜態規則寫在 `rules/yara/<同名底線版>.yar`。
4. 新的行為規則加進 `detection-heuristics.md`，並標明來源案例。
5. 排查時確認為正常的項目加進 `triage-playbook.md` 的誤判白名單。
6. 歸屬未驗證的家族名稱一律標「未驗證」，不要憑單一來源下結論。
