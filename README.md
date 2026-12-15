# 洛伊日本節點一鍵開關（LoyVPN-JP）

作者：**啪啦本舖洛伊（[palahonpo.com](https://palahonpo.com/)）**

<p align="center"><img src="docs/preview.png" alt="LoyVPN-JP 介面預覽" width="420"></p>

> **免費開源聲明**：本工具由啪啦本舖洛伊免費開源製作，採 MIT 授權，**免費提供個人使用、無廣告、不收費、不需安裝任何第三方 VPN 驅動**。全專案原始碼透明公開，不放心 `.exe` 可直接用記事本打開 `LoyVPN-JP.ps1` 或自行雙擊 `build.bat` 編譯！

幫 Windows 10 / 11 玩家省掉手動設定 Windows 內建 VPN 跟「節點掛掉又要重找」的麻煩：

- **免安裝、免系統管理員權限、體積不到 450 KB（含洛伊專屬圖示與高清向量 WPF 介面）**：直接用 Windows 內建的 **SSTP 加密 VPN**（`Add-VpnConnection` + `rasdial`），不裝虛擬網卡驅動、不改系統底層、不留背景常駐。
- **只連日本筑波大學官方公開學術節點（`public-vpn-*.opengw.net`）**：自動從日本筑波大學 SoftEther VPNGate 抓最新日本線上節點並即時測試 TLS 443 通暢度，避開來路不明的私人中繼站；連不上自動換下一個！
- **一鍵連日本／一鍵斷線／一鍵清除**：內建目前出口國家偵測（未連日本時自動把你的家用 IP 隱碼保護，截圖不怕外洩），課完按一下立刻斷線，還能一鍵清除本機 `RoiVPN-JP` 設定檔（絕不動你原本已有的 VPN）。
- **兩種版本任選**：懶人直接開 GUI 介面 **`LoyVPN-JP.exe`**；硬核玩家可直接審計執行純文字 **`LoyVPN-JP.ps1`**。

> **English summary.** `LoyVPN-JP` is a tiny (~40 KB), zero-dependency, MIT-licensed Windows 10/11 GUI & PowerShell toggle that creates and dials a user-scoped native Windows SSTP VPN connection strictly using live official University of Tsukuba VPNGate Japanese relays (`public-vpn-*.opengw.net`). Zero drivers, zero admin rights, instant disconnect & profile cleanup.

---

## 最簡單用法（3 步驟完成）

1. 到右側 **[Releases](../../releases)** 下載 **`LoyVPN-JP.exe`**（免安裝單檔；或下載純文字版 `LoyVPN-JP.ps1`）。
   - *小提示*：因為免費開源工具未買年費數位簽章，第一次打開若跳 Windows 藍色「Windows 已保護您的電腦」，點「**其他資訊**」→「**仍要執行**」即可（詳細原始碼審計與自編教學見 [SECURITY.md](SECURITY.md)）。
2. 點「**一鍵連上日本節點**」，等待約 3～8 秒看到畫面顯示 **「目前網路出口：日本 (JP)」** 就代表切換成功。
3. 開啟遊戲官方 PC 端商城或 **Epic 日區帳號**結帳（以日幣計價）；**結帳完成後務必點「一鍵斷線」切回原本網路！**

---

## 以《白銀之城》為例：為什麼很多人切日區？

| 課金通路 | 6480 最高檔參考價 | 差異與特色 |
|---|---:|---|
| 台灣區直儲 | `NT$3,290` | 最省事，但匯率定價偏高 |
| 官方 PC 端切日幣直課 | `¥12,000`（約 `NT$2,460～2,500`） | 一單現省約 `NT$790～830`，無需重辦 Epic 帳號 |
| **Epic 日區帳號課金** | `¥12,000`（約 `NT$2,460～2,500`）＋ **5% Epic 點數回饋** | 除日幣價差外再拿約 `¥600`（`~NT$123`）點數，長期課差最多 |

*(註：實際扣款金額依當日銀行匯率與海外刷卡手續費約 1.5% 為準；日區 Epic 需使用日區帳號。)*

---

## 不想用程式？純手動 4 步 Windows 內建設定法

你也可以完全不下載任何程式，自己開 Windows 設定填這 5 格：

1. 打開 Windows **設定** → **網路和網際網路** → **VPN** → **新增 VPN**。
2. 照下表填寫並儲存：
   - **VPN 提供者**：Windows (內建)
   - **連線名稱**：`VPN-JP`（隨便取）
   - **伺服器名稱或位址**：`public-vpn-152.opengw.net`（若滿載可換 `public-vpn-150.opengw.net`、`public-vpn-75.opengw.net`、`public-vpn-151.opengw.net`，最新名單見 [vpngate.net](https://www.vpngate.net/)）
   - **VPN 類型**：`安全通訊端通道通訊協定 (SSTP)`
   - **登入資訊的類型**：`使用者名稱與密碼`
   - **使用者名稱 / 密碼**：都是小寫 **`vpn`**（勾選記住登入資訊）
3. 回到 VPN 列表按 **連線**，課完按 **中斷連線**。

---

## 自行從原始碼編譯（不需安裝 Visual Studio 或 .NET SDK）

Windows 10 / 11 系統本身就內建 `.NET Framework 4.x` 編譯器 `csc.exe`，拉下本專案後直接雙擊：

```bat
build.bat
```

1 秒即可產出完全相同的 `dist\LoyVPN-JP.exe`。

---

## 安全提醒與免責聲明（請務必閱讀）

1. **課完務必立刻斷線**：本工具連接的是日本筑波大學公開免費學術實驗節點（VPNGate）。雖然遊戲／Epic 結帳皆走 HTTPS/TLS 端對端加密，仍建議**僅在載入日幣商城與結帳這 1～2 分鐘開啟**，切勿長期掛著打遊戲、下載大檔或登入網路銀行。
2. **跨區風控風險自負**：部分遊戲與平台對於頻繁跨區支付可能有防詐審核、鎖單或改區風險，請玩家自行評估後再使用。
3. **本專案僅提供 Windows 原生 VPN 設定自動化**，不修改任何遊戲檔案、不繞過任何付費驗證、不販售任何服務。
