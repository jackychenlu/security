---
name: new-case-study
description: 新增或更新一個惡意程式感染案例——同步寫 docs/case-studies、iocs/*.json、rules/yara、docs/detection-heuristics.md（與 triage-playbook 誤判白名單），四處用同一個案例名稱，改完驗證規則與測試。使用者提供新的感染分析、IOC、雜湊或要補既有案例時使用
---

# 新增／更新案例

範本是現有的 `renpy-fake-game-msbuild-loader`：四個檔案用同一個 kebab-case 案例名稱（YARA 檔用 snake_case）。

## 1. 案例文件 `docs/case-studies/<name>.md`

章節照範本：攻擊鏈總覽 → 時間軸 → 各階段細節 → 推測但未觀察到的行為 → MITRE ATT&CK 對照 → 清除步驟（註明是否實際驗證）→ 偵測重點。
推測與觀察到的分開寫；只有單一來源的寫「未驗證」。

## 2. IOC `iocs/<name>.json`

欄位照範本：`name`、`description`（指回案例文件）、`family`、`confidence_notes`、`hashes_sha256`（每筆帶 `file`、`role`、`size`）、
`benign_reference_hashes_sha256`（誘餌裡的正常檔，避免誤殺）、`network`（每筆帶 `confidence`；CDN 共用 IP 標 low）、
`scheduled_tasks`、`paths`。雜湊一律小寫 SHA-256。

## 3. YARA `rules/yara/<name_snake>.yar`

- 規則名、`meta` 帶 `description`、`reference`（案例文件路徑）、`confidence`
- 字串要能區分惡意與正常版本（不要只比對誘餌裡的正常程式）

## 4. 行為規則 `docs/detection-heuristics.md`

新行為照現有編號接續（程序 P、常駐 S、檔案 F），寫訊號強度與已知誤判；
排查時確認為正常的項目加進 `docs/triage-playbook.md` 的誤判白名單。
掃描器實作了哪些規則列在 README「檢查範圍」，新增實作時同步更新。

## 5. 驗證

```bash
cargo build --release
target\release\aegis.exe rules      # 規則能編譯、IOC JSON 能解析
cargo test --workspace
```

不取得、不執行真樣本；需要測試資料時用 `crates/aegis-core/tests/` 的假樣本方式。
