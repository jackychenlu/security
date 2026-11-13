# security

防毒工具 aegis（Rust）與它讀的威脅情資：實機感染案例、IOC、YARA 規則、行為偵測規則。目錄與功能說明見 `README.md`。

## 指令

```bash
cargo build --release
cargo test --workspace                 # 核心單元測試＋ tests/fixture_scan.rs（假樣本，不碰真系統）
cargo clippy --workspace               # 保持 0 警告
target\release\aegis.exe rules         # 改了 rules/ 或 iocs/ 後先跑：編譯並檢查規則
```

## 安全邊界（每條都有後果，不可違反）

1. **不取得、不執行、不解壓真的惡意樣本**。分析只用案例裡記錄的雜湊、路徑、行為；測試用 `crates/aegis-core/tests/` 的假樣本
2. **對真實系統只跑唯讀指令**：`scan`、`health`、`hash`、`rules`、`quarantine list` 可以直接跑；
   `clean`、`quarantine restore`、停用驅動服務、改 Defender 設定**一律先問使用者**（會搬動或還原使用者的檔案、改系統狀態）
3. `health` 只讀不改；它列出的修正指令交給使用者自己執行
4. IOC 裡的 C2 位址、下載網址不要用 curl／瀏覽器去連，只記錄
5. 威脅情資（LOLDrivers 等）只用授權允許的來源，新增來源前在 `docs/open-source-references.md` 記下授權

## 新增或更新案例

用 `/new-case-study`：一個案例要同時改 `docs/case-studies/`、`iocs/*.json`、`rules/yara/`、`docs/detection-heuristics.md`
（必要時 `docs/triage-playbook.md` 的誤判白名單），四處用同一個案例名稱，改完跑 `aegis rules` 與 `cargo test`。

## 慣例

- 偵測規則標訊號強度（高／中／低）與已知誤判；只有單一來源的推測寫「未驗證」
- 掃描核心的規則直接讀本 repo 的 `rules/` 與 `iocs/`，改格式要同步改 `crates/aegis-core` 的解析與測試
- 既有程式碼沒有統一跑過 rustfmt：改檔時不要順手整檔格式化，免得 diff 混進大量格式變動

## 跨專案共用設定

本專案的埠段、Tailscale 入口等整台開發機共用的設定，集中記在 shared-runner repo
（github.com/nexora-teddy/shared-runner，clone 在與本 repo 同層的 `shared-runner` 目錄），本檔不另存副本：
`workspace/CLAUDE.md` 是索引，本專案的埠見 `docs/ports.md`、Tailscale 入口見 `docs/tailscale.md`。要新增或改埠、改 tailscale serve／funnel、
改專案設定裡引用的 tailnet 網址，先照 `docs/change-process.md` 開 PR 申請，合併後才動手。
