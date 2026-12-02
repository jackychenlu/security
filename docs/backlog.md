# 待辦需求

本專案沒有 Trello 看板，待辦需求記在這裡，格式照 D 單章節（目的／分析／開發／測試／參考資料）。
做完的項目從本檔移除，歷程看 git。

---

## 不可信輸入解析器的屬性測試與 fuzz

### 目的

aegis 會讀取系統上任意的驅動檔，也會解析從網路下載的 LOLDrivers 資料。這些解析器遇到任何輸入都不能 panic 或越界，否則一個構造過的檔案就能讓掃描中斷。

### 分析

- `crates/aegis-core/src/pe.rs` `authentihash_sha256`：手寫的 PE 結構解析，被 `scan/drivers.rs` 與 CLI `hash` 指令呼叫，輸入是磁碟上任意檔案的內容
- 目前的讀取都經過 `rd16`／`rd32` 的 `get` 與 `checked_add`，但區段排序、憑證表、尾端資料這些位移運算還沒有系統性的隨機輸入測試
- `crates/aegis-core/src/feeds.rs` `parse_loldrivers`：解析下載下來的 JSON，欄位缺漏或型別不對時應該回錯誤，不能 panic
- `cache.rs` 的 postcard 快取損壞時已經用 `.ok()` 退回空快取
- `proptest` 可以在 stable 跑、直接進 `cargo test`；`cargo fuzz` 要 nightly，可以當作額外工具
- 只用合成資料，不取得、不使用真的惡意樣本（遵守 CLAUDE.md 安全邊界）

### 開發

- [ ] aegis-core 加 `proptest` 開發依賴
- [ ] `pe.rs`：任意位元組不 panic；從合法的最小 PE 出發隨機改標頭欄位（`e_lfanew`、區段數、區段位移與大小、憑證表目錄）不 panic，越界時回 `None`
- [ ] `pe.rs`：同一份 PE 只改 CheckSum 或憑證表內容時，authentihash 不變
- [ ] `feeds.rs`：任意 JSON 值與任意位元組輸入給 `parse_loldrivers`，只會回 `Ok` 或 `Err`
- [ ] （選做）`fuzz/` 目錄加 cargo-fuzz target，說明如何用 nightly 執行

### 測試

- [ ] `cargo test --workspace` 通過（含新的屬性測試）
- [ ] `cargo clippy --workspace` 0 警告
- [ ] 找到的 panic 修掉後，把觸發輸入留成固定的回歸測試

### 參考資料

- `crates/aegis-core/src/pe.rs`、`crates/aegis-core/src/feeds.rs`、`crates/aegis-core/src/scan/drivers.rs`
- proptest：https://github.com/proptest-rs/proptest
- cargo-fuzz：https://github.com/rust-fuzz/cargo-fuzz
