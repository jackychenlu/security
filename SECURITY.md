# Security Policy

## 回報漏洞

發現安全問題請不要開公開 issue，改用 GitHub 的
[Private vulnerability reporting](https://github.com/jackychenlu/security/security/advisories/new)
私下回報，並附上重現步驟與影響範圍。維護者會盡快確認與修復。

## 支援範圍

僅最新 main 分支版本接受安全修復。

## 使用者注意事項

- IOC 中的網域/IP 是惡意基礎設施指標，僅供偵測比對，請勿連線；C2 IP 為 Cloudflare 共用位址、信心 low，不可單獨封鎖。\n- 不要提交真實惡意樣本、個人路徑或主機資訊；案例文件先去識別化。\n- `clean` 會隔離檔案，執行前先以 `scan` 唯讀確認。
