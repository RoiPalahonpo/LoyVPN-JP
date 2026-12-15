# 安全性與程式碼審計說明（SECURITY）

我們完全理解玩家對「免費 `.exe`＋課金＋VPN」的合理戒心，因此本專案刻意設計成 **單檔、零外部依賴、100% 明文可審計**。

## 1. 這個程式實際上只做了哪 3 件事？

整支程式全部寫在單一檔案 [`src/LoyVpnJp.cs`](src/LoyVpnJp.cs)（約 450 行），你可以直接打開逐行檢查：

1. **抓節點清單**：向日本筑波大學 VPNGate 官方接口 `https://www.vpngate.net/api/iphone/` 抓公開清單，並以嚴格白名單正則 `^public-vpn-\d{1,5}\.opengw\.net$` **只保留日本筑波大學官方公開節點**（過濾掉所有未知私人住宅節點與任何不合法字元），再對 `443` 埠做標準 TLS 握手驗證（驗證系統信任的 `*.opengw.net` 憑證）。
2. **呼叫 Windows 內建 VPN**：只用目前使用者權限（不要求管理員 UAC）呼叫 Windows 原生指令 `Add-VpnConnection`、`rasdial.exe`、`Remove-VpnConnection`，建立專屬名稱 `RoiVPN-JP`（不會動到你原本設定好的任何 VPN）。
3. **確認出口國家**：向 `https://ipwho.is/`（備援 `https://ipinfo.io/json`）查詢目前出口國家與 IP，讓你肉眼確認已切成 `JP` 或已切回原本網路（未連日本時自動把你的家用 IP 後兩碼隱碼為 `x.x.*.*`）。

**本程式絕對不會**：
- 安裝任何驅動、服務、開機自啟或背景常駐
- 讀取瀏覽器 Cookie、帳密、信用卡資訊或任何遊戲資料夾
- 連線到任何開發者自有伺服器（沒有遙測、沒有統計、沒有自動更新下載）

## 2. 為什麼第一次開 `.exe` 可能會跳 Windows SmartScreen 藍色警告？

個人免費開源工具沒有花每年數百美元購買 EV 程式碼簽章憑證，任何未簽章的新 `.exe` 在 Windows 10/11 都會觸發 SmartScreen「未知的發行者」提示。

如果你不想點「仍要執行」，你有兩種 **100% 零信任替代用法**：
- **方法 A（直接跑明文腳本）**：用記事本看完 [`LoyVPN-JP.ps1`](LoyVPN-JP.ps1) 的每一行後，直接用 PowerShell 執行。
- **方法 B（本機自己編譯）**：看完 [`src/LoyVpnJp.cs`](src/LoyVpnJp.cs) 後雙擊 [`build.bat`](build.bat)，用你電腦裡 Windows 內建的 `csc.exe` 自己編出 `dist\LoyVPN-JP.exe`。
- **方法 C（完全不用程式）**：直接照 [`README.md`](README.md) 裡的 4 步手動填進 Windows 內建 VPN 設定。
