<div align="center">

<img src="docs/assets/logo.svg" width="96" height="96" alt="Honeypot Detector Logo" />

# Honeypot Detector

**面向 Android 9–18（重點覆蓋 13–18）無特權應用沙盒的確定性系統完整性研究框架**

[简体中文](README.md) · [English](README.en.md) · **繁體中文** · [日本語](README.ja.md)

[![Release](https://img.shields.io/github/v/release/mingzun09/Honeypot-Detector?style=flat-square&color=F59E0B&label=Release)](https://github.com/mingzun09/Honeypot-Detector/releases/latest)
[![Android](https://img.shields.io/badge/Android-9%E2%80%9318%20(API%2028%2B%20%C2%B7%20Focus%2013%E2%80%9318)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Native](https://img.shields.io/badge/Core-Zero--STL%20C%2B%2B20%20%C2%B7%20Kotlin-00599C?style=flat-square)](#一多語言核心架構與零污染流水線)
[![ABI](https://img.shields.io/badge/ABI-arm64--v8a%20%C2%B7%20armeabi--v7a%20%C2%B7%20x86__64-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Probes](https://img.shields.io/badge/Probes-55%20Deterministic%20Checks-126B56?style=flat-square)](#二4-大技術域與-55-項探針全景矩陣)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)

[下載最新版 APK](https://github.com/mingzun09/Honeypot-Detector/releases/latest) · [架構與流水線](#一多語言核心架構與零污染流水線) · [55 項探針矩陣](#二4-大技術域與-55-項探針全景矩陣) · [用戶端與報告](#三用戶端體驗與結構化分析報告) · [多廠商校準](#四跨版本與多廠商oem實機校準摘要) · [建置與測試](#五建置測試與驗證指南windows-powershell) · [架構詳解](docs/ARCHITECTURE_AND_PROBES.zh-TW.md)

</div>

---

> [!IMPORTANT]
> **研究用途與來源聲明**：本專案程式碼、架構設計與技術文件均由 **Gemini Neon** 生成，僅供 Android 系統安全機制、底層完整性校驗原理與跨廠商相容性工程研究學習參考，不代表任何正式、商業或生產級別的檢測能力，亦不構成對任何裝置、系統或應用執行環境的安全背書。請勿直接用於生產風控、合規認證或任何違反當地法律法規與平台協議之用途。

---

## 核心特性一覽

| 維度 | `v2.6.8` 設計指標 |
| :--- | :--- |
| **執行邊界** | 一般無特權應用沙盒（無特殊權限、`Seccomp=2`），55 項檢測 100% 離線執行；網路權限僅用於設定頁手動檢查更新（強制 HTTPS、限定 GitHub 網域、64KB 回應上限）。 |
| **原生底座** | 零 STL C++20（`-DANDROID_STL=none -fno-exceptions -fno-rtti -fno-use-cxa-atexit`）+ RAII 原語 + ARM64 / ARM32 / x86_64 最小系統呼叫抽象層，64 位元支援 16KB 頁對齊，零 `libc++` / `__cxa_atexit` 自污染。 |
| **確定性不變量** | 全部 55 項檢測基於 AOSP 與 Linux 內核原始碼級行為不變量與自校準通道，標題皆採用中性異常表述，每項輸出完整結論摘要、核心證據串與全量 `rawEvidence` 原始欄位。 |
| **金鑰與生物認證** | 內建 Google 官方硬體證明根證書（2016–2026，含後量子根）與 **1,828** 筆官方離線吊銷快照；整合官方 SOTER SDK（BSD-3-Clause）；支援 6 態啟動狀態判別與離線純 RKP 安全降級。 |
| **用戶端與驗證** | Material 3 Expressive（緊湊分組圓角清單、漸進摺疊遙測與取證、隨捲收攏 FAB、三檔寬螢幕響應式／NavigationRail 雙欄儀表板、即時階段與波浪進度、中英雙語、動態取色與 `.md` / JSON 匯出）；通過 44 項 JVM 單測、95 項原生雙架構（`x86_64` / `arm64-v8a`）單測與 Release Lint 0 錯誤校驗。 |

---

## 一、多語言核心架構與零污染流水線

### 1.1 多語言職責邊界

| 層級 | 技術棧 | 職責範圍與記憶體安全策略 |
| :--- | :--- | :--- |
| **底層系統呼叫層** | ARM64 / ARM32 / x86_64 最小組合語言（`hb_arch_syscall.hpp`、`hb_syscall_arm32.S`） | 提供直接系統呼叫封裝、`fork` 後非同步訊號安全呼叫與受控架構指令存取，非目標架構自動提供安全退化路徑。 |
| **原生探針核心** | 零 STL C++20（`native-core/src/*.cpp`、`hb_raii.hpp`） | 使用 `ScopedFd`、`ScopedMmap`、`OwnedBuf`、`SafeJsonWriter`、`ScopedAIBinder`、`ScopedAParcel`、`CheckedSpan` 消除空指標與資源洩漏，不連結 `libc++` 避免污染連結器與退出回呼表。 |
| **Android 編排與 UI** | Kotlin + Jetpack Compose MD3E（`app/src/main/java/...`） | 透過 `NativeProbeGateway` 與 `ProbePipelinePlanner` 解耦原生橋接與排程編排，支援跨子域定向探測、硬體金鑰證明解析、SOTER 協議校驗與結構化 `.md` 報告生成。 |

### 1.2 6 階段零自污染流水線

多項檢測若隨意混跑會互相干擾（例如提前 `fork()` 會改變記憶體頁狀態、提前載入函式庫會改變連結器狀態、並發佔用硬體金鑰槽位會互相驅逐）。因此 `v2.6.8` 依副作用大小將全部檢測排成 6 個階段：前兩階段先「凍結現場」唯讀採樣，後續階段再逐步執行有副作用的檢測，並把會改變行程狀態的操作放進一次性子行程或獨立行程中完成（配備引擎級看門狗、Native `fork()` 超時回收與 RKP 網路超時自適應硬體加速）。

```mermaid
flowchart TD
    P0["Phase 0 · 唯讀快照（歸攏式）<br/>最先凍結記憶體映射、掛載表、檔案句柄、已載入函式庫與系統屬性<br/>供記憶體完整性、退出回呼、訊號處理器、屬性與策略時間戳類檢測複用"]
    P1["Phase 1 · 唯讀分區遍歷（歸攏式）<br/>一次有界遍歷系統唯讀分區與熱點檔案／目錄<br/>供中繼資料、目錄佈局、掛載拓撲、句柄一致性與目錄游標類檢測複用"]
    P2["Phase 2 · 證書鏈與系統服務審計（歸攏式）<br/>一次產生標準金鑰矩陣，完成證書鏈、信任根、吊銷與啟動態判別<br/>並唯讀審計除錯設定、多服務可見性與執行時代理"]
    P3["Phase 3 · 低副作用單點檢測（分段式）<br/>原生金鑰庫介面、編譯守護通訊端、唯讀映射寫入權限、跨掛載重新命名<br/>檔案事件監控、優先權雙向一致性、安全強制模式"]
    P4["Phase 4 · 高副作用強隔離檢測（分段式）<br/>金鑰協議邊界、強安全晶片約束、操作句柄生命週期、金鑰特徵差分串行執行<br/>內核入口、系統呼叫 ABI、截斷邊界與閾值階躍各自於一次性子行程執行"]
    P5["Phase 5 · 跨行程對照（分段式，背景並行）<br/>生物認證硬體金鑰協議、無介面行程連結器分配、早期讀寫記帳<br/>隔離孵化器策略審計、設定鏡像一致性與三行程視野差分"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5
```

---

## 二、4 大技術域與 55 項探針全景矩陣

> [!TIP]
> 各項檢測的完整原理、AOSP / Linux 內核原始碼依據與降級邊界請參閱 [docs/ARCHITECTURE_AND_PROBES.zh-TW.md](docs/ARCHITECTURE_AND_PROBES.zh-TW.md)。點擊下方任一技術域即可展開與 App 卡片一致的 55 項檢測清單。

| 技術域 | 數量 | 核心覆蓋範圍 | 執行階段 |
| :--- | :---: | :--- | :---: |
| **域 A · 硬體證明與金鑰鏈** | **14** | 證書鏈與官方硬體根、DER / CBOR 解析、RKP 與 1,828 筆離線 CRL、KeyMint / StrongBox 協議邊界、原生 Keystore2 Binder、SOTER 生物認證硬體金鑰 | P2 · P3 · P4 · P5 |
| **域 B · 執行時、行程空間與系統服務** | **24** | 核心 ELF 髒頁 / RELRO / BTI / 程式碼段與 2,048 庫 GOT 審計、Bionic `atexit`、CFI 影子頁、雙層 `rt_sigaction`、SELinux 策略審計、跨服務可見性、安裝會話、可見性時序／儲存與跨服務設定帳本審計 | P0 · P2 · P3 · P4 · P5 |
| **域 C · 掛載拓撲與檔案系統** | **9** | 唯讀分區中繼資料與目錄實體佈局、8 KiB 串流唯讀映射校驗、跨掛載重新命名邊界、掛載拓撲與傳播組過濾、句柄與 `inotify` 底層一致性 | P0 · P1 · P3 |
| **域 D · 內核底座與安全策略** | **8** | 隔離孵化器安全狀態頁、三行程掛載與目錄視野差分、屬性共享記憶體域、行程入口與 vDSO / CPU 標識、系統呼叫 ABI 哨兵頁與策略時間戳斷層 | P0 · P3 · P4 · P5 |

<details>
<summary><strong>域 A：硬體證明與金鑰鏈（14 項）</strong></summary>

| 編號 | 檢測項（展示標識） | 階段 | 檢測原理 |
| :--- | :--- | :---: | :--- |
| **A1** | 證明金鑰雙引擎一致性與跨級隔離（`att_attest_key_split`） | P2 | 以同一 TEE 分別簽發一般金鑰與「證明金鑰」衍生金鑰，比對信任根、版本與安全級別，並確認混合用途與跨安全級簽發會被硬體拒絕。 |
| **A2** | 硬體證書鏈簽章與信任根校驗（`att_chain_root`） | P2 | 逐級驗簽證書鏈與金鑰識別碼銜接，確認最終錨定於 Google 官方硬體根證書。 |
| **A2** | 多金鑰矩陣與安全晶片聲明一致性（`att_multikey_matrix`） | P2 | 交叉比對 EC、RSA 與強安全晶片在系統特性、廠商設定與證書中的聲明；對未預置遠端設定的裝置做活體確認以避免誤報。 |
| **A3** | 硬體證明 DER 結構與擴展欄位校驗（`att_der_structure`） | P2 | 依規範校驗證明擴展的編碼順序與關鍵欄位，識別遭軟體重新拼裝的證明結構。 |
| **A3** | 裝置屬性證明與實體 GPU 一致性（`att_device_props_gpu`） | P2 | 比對證書中的品牌／型號與系統屬性、真實 GPU 廠商資訊，識別遭靜默剝離或竄改的裝置屬性。 |
| **A4** | 原生金鑰庫 AIDL 中繼資料與句柄單例（`att_binder_aidl`） | P3 | 直接與系統金鑰庫服務通訊，校驗介面版本、介面雜湊與安全級別句柄是否同源且唯一。 |
| **A5** | 強安全晶片演算法禁區與硬體約束（`att_strongbox_limits`） | P4 | 要求強安全晶片不支援的演算法並確認被硬體拒絕；軟體模擬實作常會錯誤放行。 |
| **A6** | 金鑰證明協議邊界與單次使用約束（`att_keymint_bounds`） | P4 | 測試挑戰值長度邊界、單次使用次數、金鑰協商用途與匯入來源等協議約束是否被嚴格執行。 |
| **A7** | 信任根摘要與同源安全補丁一致性（`att_rot_vbmeta`） | P2 | 比對信任根中的啟動金鑰／摘要與系統屬性、同分區補丁級別及 ROM 編譯時間的因果關係，並識別屬性遭改寫後的殘痕。 |
| **A7** | 持久化哨兵金鑰鏈不可變性監測（`att_sentinel_immutability`） | P2 | 首次執行時保存一把哨兵金鑰，之後每次比對其證書鏈是否被靜默替換並即時驗簽。 |
| **A8** | 遠端設定、證書吊銷與啟動態判別（`att_rkp_crl_egreen`） | P2 | 解析遠端金鑰設定中服務端簽署的啟動狀態，比對離線官方吊銷清單與模組雜湊，將啟動態細分為 6 種。 |
| **A9** | 金鑰庫操作句柄生命週期與異常鏈一致性（`att_binder_lifecycle`） | P4 | 觀察金鑰操作的中止／完成流程、異常訊息格式、「僅限早期啟動」金鑰的拒絕行為與加密耗時下限，識別合成的代理金鑰庫。 |
| **A10** | 金鑰特徵閉環與包裝匯入差分（`att_char_wrap_diff`） | P4 | 比對證書聲明與金鑰庫底層紀錄的硬體特徵，並透過包裝金鑰匯入、單次使用差分行為識別證明鏈竄改。 |
| **A11** | 生物認證硬體金鑰協議與邊界校驗（`biometric_key_protocol`） | P5 | 整合官方 SOTER SDK，校驗生物認證硬體金鑰的簽章根、未認證簽章拒絕行為、參數邊界、裝置識別一致性與安全環境（TA）存活狀態；相容各廠商合法差異，並聯合 C3 / C5 / D2 / B16 識別「服務遭隱藏後偽裝為不支援」。 |

</details>

<details>
<summary><strong>域 B：執行時、行程空間與系統服務（24 項）</strong></summary>

| 編號 | 檢測項（展示標識） | 階段 | 檢測原理 |
| :--- | :--- | :---: | :--- |
| **B1** | 核心共享庫髒頁、RELRO 與 BTI 完整性（`elf_smaps_relro_bti`） | P0 | 預載的 6 個核心庫程式碼段應保持零髒頁、唯讀重定位區不應被私有改寫；並核對 ARMv9 BTI 標記與異常影子備份映射。 |
| **B2** | 隔離行程連結器槽位分配與匿名頁校驗（`isolated_linker_alloc`） | P5 | 於無介面短命行程中先後載入兩個空函式庫，觀察連結器分配器的槽位回收規律與匿名可執行頁。 |
| **B3** | 行程退出回呼表指標合法性與重壓實代數（`bionic_atexit_audit`） | P0 | 遍歷退出回呼表，確認每個回呼都指向已登記的系統庫程式碼，並校驗回呼表重壓實的數學規律。 |
| **B4** | 記憶體映射與連結器閉環及隱身映像審計（`vma_linker_closure`） | P0 | 將記憶體映射與連結器已載入清單對帳，找出未登記可執行頁、抹除標頭的 ELF 映像、偽裝 JIT 快取與鎖定跳板頁。 |
| **B5** | 核心共享庫程式碼段磁碟與記憶體一致性（`core_elf_text_audit`） | P0 | 將核心庫的記憶體程式碼段（最高 32MB）與磁碟檔案逐位元組比對。 |
| **B5** | 全量符號跳轉表與全域偏移表歸屬審計（`full_elf_got_audit`） | P0 | 審計至多 2,048 個已載入函式庫的 `DT_REL` / `DT_RELA` 函式跳轉表項（分塊安全拷貝），確認全部指向合法函式入口。 |
| **B5** | 行程句柄、匿名記憶體檔案與通訊端環境（`proc_fd_memfd_env`） | P0 | 檢查異常密封的匿名記憶體檔案、偽裝真實路徑的匿名包裝句柄（`ANON_INODE_FS_MAGIC`／字元裝置零裝置號）、連向特權對端的通訊端與執行緒狀態。 |
| **B6** | 使用者行程優先權系統呼叫雙向一致性（`user_prio_consistency`） | P3 | 比對依使用者查詢與設定優先權的雙向結果，並以「主動上下文切換計數 1:1 鎖步」識別遭使用者態通知機制攔截的系統呼叫。 |
| **B6** | 核心存活系統錨點 UID 優先權查詢（`live_anchor_prio`） | P3 | 對必然執行中的系統元件 UID 查詢優先權，確認未被選擇性隱藏。 |
| **B7** | 系統除錯設定一致性與安裝來源簽章閉環（`debug_settings_install_src`） | P2 | 交叉比對設定項、底層屬性與 USB 狀態中的除錯開關，並校驗系統套件安裝來源簽章閉環（相容 Android 17 原生脫敏）。 |
| **B8** | 多系統服務套件可見性與清單單調性（`multiservice_pkg_matrix`） | P2 | 從套件管理、WebView、桌面、媒體等多個系統服務交叉查詢同一批應用，識別僅在部分通道被隱藏的情況。 |
| **B8A** | 執行時核心方法標記與建構子完整性（`runtime_method_ctor`） | P2 | 檢查框架純 Java 方法是否被改為原生方法、核心建構子的存取級別是否遭竄改。 |
| **B8A** | 系統服務 Binder 與管理器代理完整性（`service_binder_proxy`） | P2 | 確認套件管理器等系統服務代理物件仍為系統原生類別。 |
| **B8A** | 類別載入器鏈與反射呼叫堆疊完整性（`classloader_stack_audit`） | P2 | 檢查類別載入器層級與呼叫堆疊中是否混入外來模組。 |
| **B9** | 全域 SELinux 策略類型與越權規則審計（`sepolicy_neverallow_audit`） | P5 | 於隔離孵化器中查詢內核策略，識別非原廠注入的策略類型與違反 Android 相容性規範（CTS neverallow）的越權規則。 |
| **B10** | 控制流完整性影子頁零殘影校驗（`cfi_shadow_integrity`） | P0 | 掃描已駐留的控制流完整性影子頁，找出與所有已載入函式庫都對不上的永久殘影——即使注入程式碼自行卸載也會留下。 |
| **B11** | 編譯守護抽象通訊端與編譯參數異常（`dex2oat_socket_audit`） | P3 | 探測由編譯器檔案中繼資料推導出的異常抽象通訊端與編譯參數降級；系統禁止讀取中繼資料時自動降級為「不可用」。 |
| **B12** | 訊號處理器歸屬與備用訊號堆疊閉環（`sigaction_ownership`） | P0 | 對致命訊號執行使用者態與內核原始 `rt_sigaction` 雙層唯讀審計，確認處理器與備用堆疊均落於已登記系統庫程式碼段內。 |
| **B13** | 隔離視角設定鏡像與活體行程一致性（`isolated_profile_cgroup`） | P5 | 於隔離行程中比對應用設定目錄與資料目錄、活體行程群組與優先權查詢結果，識別依應用的選擇性隱藏（應用卸載殘留不會誤報）。 |
| **B14** | 使用者優先權查詢跨閾值響應階躍異常（`prio_threshold_step`） | P4 | 對不存在的 UID 在 10000 邊界兩側做對稱計時採樣，識別選擇性規則帶來的響應階躍（啟發式，含 1.5 秒逾時保護）。 |
| **B15** | 行程早期讀寫記帳與通道自檢（`early_io_accounting`） | P5 | 比對名稱等長的一般行程與隔離行程在啟動最早時刻的內核讀寫計數，識別額外的二進位短寫通訊握手（啟發式，已過濾廠商日誌干擾）。 |
| **B16** | 安裝會話套件存在性與側載紀錄閉環審計（`pkg_installer_oracle`） | P5 | 零權限結合增量安裝會話校驗短路差異（三點正負自校準 + 命中近鄰複核，零彈窗）、合規深鏈與打包結構多訊號審計（穿透改包名／重打包）及廠商唯讀側載紀錄，核驗高風險特權／注入管理套件並聯動 A11 反隱藏。 |
| **B17** | 應用可見性時序與儲存中繼資料聯合審計（`pkg_visibility_correlator`） | P5 | 繞過用戶端快取直調無快取套件查詢 Binder（定向高危包交錯 ABBA 漏斗 + 活體第三方 UID 單峰右尾離群檢驗），並聯合 `/data/app` 檔案系統中繼資料物理下界與自校準外部儲存目錄殘留交叉核驗（同包雙通道命中升級 Tier 1）。 |
| **B18** | 跨服務套件可見性與系統設定帳本審計（`cross_service_pkg_oracle`） | P5 | 零權限、零 Hidden API 繞過整合 5 條自校準跨服務通道：Android 15+ 公開 `LauncherApps#getAppMarketActivityIntent` 三點單例比對（含粗暴回傳 `null` 竄改識別）、AOSP 跨服務與 `DeviceIdle` 門控核驗、品牌門控 OEM 唯讀服務（ColorOS 行程／權限庫、小米／三星／vivo 公開權限庫／榮耀）及 41 項多品牌系統設定與原生屬性帳本（並與 B17 時序聯合提權、協同 A11）。 |

</details>

<details>
<summary><strong>域 C：掛載拓撲與檔案系統（9 項）</strong></summary>

| 編號 | 檢測項（展示標識） | 階段 | 檢測原理 |
| :--- | :--- | :---: | :--- |
| **C1** | 唯讀分區中繼資料屬性與合成節點異常（`vfs_ro_metadata`） | P1 | 唯讀分區檔案應保留檔案系統原生屬性標記、不可變位元與合法節點號範圍；並識別屬性自相矛盾的虛擬目錄。 |
| **C2** | 隔離子行程唯讀映射與寫入權限異常（`vfs_ro_mmap_w_ok`） | P3 | 於一次性子行程中以 8 KiB 串流解析 `/proc/self/maps`，檢查唯讀檔案的寫入權限回傳值與映射後的裝置／節點資訊是否一致，識別遭重導至可寫分區的檔案。 |
| **C3** | 唯讀目錄實體佈局與真實路徑異常（`vfs_ro_dirent`） | P1 | 校驗唯讀目錄的偏移、字典序、連結數與「目錄位元組帳本」，識別遭過濾隱藏的目錄項；即使目錄大小與連結數遭偽造也能發現。 |
| **C4** | 跨掛載點重新命名邊界與暫時骨架目錄異常（`vfs_rename_boundary`） | P3 | 利用跨掛載點重新命名回傳的錯誤碼差異，識別隱藏的子掛載與暫時骨架目錄。 |
| **C5** | 掛載拓撲、掛載間隙與疊加掛載異常（`vfs_mount_topology`） | P1 | 審計掛載表視圖一致性、孤立父掛載、後置掛載與非廠商疊加掛載（內建廠商合法唯讀疊加白名單），同時記錄經傳播組連續性過濾後的掛載標識間隙遙測（免疫強停冷啟時的內核號池碎片）。 |
| **C6** | 全域異常掛載殘留與預載頁內容異常（`vfs_global_residue`） | P0 | 檢查非標準除錯檔案系統、系統目錄遮蔽、唯讀映射孤立裝置號（懶卸載後脫離掛載表），以及孵化器預載記憶體頁與磁碟內容是否一致。 |
| **C7** | 句柄掛載標識與檔案系統中繼資料一致性（`vfs_fdinfo_consistency`） | P1 | 將檔案句柄資訊、檔案中繼資料與檔案系統標識三方比對，識別路徑級攔截。 |
| **C8** | 唯讀目錄定位冪等性與游標序列異常（`vfs_dir_lseek`） | P1 | 原生唯讀目錄的末端定位應可重複、目錄游標應為實體偏移；虛擬目錄視圖會暴露遞增的游標序列。 |
| **C9** | 檔案事件監控底層裝置號與句柄異常（`vfs_inotify_fdinfo`） | P3 | 檔案監控句柄會暴露真實底層裝置號與節點號，與一般查詢結果不一致即代表存在重導。 |

</details>

<details>
<summary><strong>域 D：內核底座與安全策略（8 項）</strong></summary>

| 編號 | 檢測項（展示標識） | 階段 | 檢測原理 |
| :--- | :--- | :---: | :--- |
| **D1** | 隔離孵化器安全策略與狀態頁一致性（`appzygote_selinux_status`） | P5 | 於隔離孵化器中交叉核對 SELinux 存取決策序號、強制狀態與狀態頁的多維介面行為，識別偽造狀態頁與策略熱重載。 |
| **D2** | 多行程唯讀掛載與目錄視野差分異常（`tri_process_view_diff`） | P5 | 主行程、隔離孵化器與隔離行程三方比對唯讀掛載與關鍵目錄／檔案指紋，識別依行程分配的不同視野。 |
| **D2S** | 安全強制模式與策略介面存取異常（`selinux_enforcing_audit`） | P3 | 一般應用本應無權讀取策略介面；一旦能讀取即代表系統處於寬容模式。 |
| **D3** | 系統屬性共享記憶體域與唯讀屬性竄改（`prop_area_integrity`） | P0 | 審計屬性共享記憶體的域劃分、唯讀屬性寫入計數、映射節點替換與序列檔相對 `ctime` 滯後、使用者建置異常除錯屬性、刪除墓碑與實體分配順序。 |
| **D4** | 行程入口錨點、內核版本與晶片標識一致（`kernel_entry_anchor`） | P4 | 比對行程入口位址的三個來源、vDSO 內核版本與處理器硬體標識。 |
| **D1A** | 內核系統呼叫 ABI 優先序與哨兵頁校驗（`kernel_abi_guard`） | P4 | 於一次性子行程中以哨兵頁驗證系統呼叫參數校驗順序是否符合原生內核，並在放行重啟系統呼叫時複核是否存在異常句柄注入。 |
| **D5** | 負長度截斷系統呼叫邊界行為異常（`abi_truncate_boundary`） | P4 | 於 ARM64 驗證原生內核對負長度截斷請求的快速失敗與訪存邊界特徵；非 ARM64 架構自動安全降級為「不可用」。 |
| **D6** | 策略節點時間戳斷層與服務軟重啟代際（`policy_timestamp_chronometer`） | P0 | 檢測策略節點修改時間與開機時間之間的斷層，以及核心服務軟重啟代際計數與崩潰恢復計數屬性一致性。 |

</details>

---

## 三、用戶端體驗與結構化分析報告

- **精簡卡片，完整取證**：主頁卡片預設摺疊保持清爽；點開任一檢測項即可看到完整結論摘要、核心證據串與全部原始欄位，無任何截斷。異常卡片同樣預設摺疊。
- **雙語與深淺色**：介面與 55 項檢測標題／摘要自動跟隨系統中英文（Android 13+ 支援單應用語言設定）；支援「跟隨系統／淺色／深色」三檔與 Material You 動態取色。
- **結構化 `.md` 報告**：一鍵匯出 Markdown 分析檔，包含執行環境總覽、分域彙總、硬體金鑰認證遙測、生物認證硬體金鑰健康遙測、置頂異常詳情、55 項總覽矩陣與依技術域摺疊的原始取證附錄；亦可一鍵複製原始 JSON。
- **手動檢查更新**：設定頁可手動讀取倉庫 [update.json](update.json) 檢查新版本，並一鍵複製完整 SHA-256 校驗值。

---

## 四、跨版本與多廠商（OEM）實機校準摘要

| 廠商／平台 | 已適配的量產機合法差異 | 零誤報處理策略 |
| :--- | :--- | :--- |
| **OnePlus / OPPO / Realme（一加 15 · OPD2404 · RMX5060 等）** | 廠商專屬唯讀疊加掛載（`/my_*`、`/mnt/opex`）；TEE 與強安全晶片跨代版本共存；聯發科 Trustonic 安全環境對未認證簽章回傳零指紋標識，且裝置標識以文字形式回傳 | 結構化唯讀疊加白名單；允許跨代版本；Android 16+ 自動切換系統模組雜湊介面；生物認證協議依簽章與硬體聲明判定並自動正規化裝置標識編碼 |
| **Xiaomi / Redmi（小米 17 Pro Max · K80 至尊版 · 2604FRK1EC · K60 · HyperOS 3/4）** | HyperOS 專屬唯讀疊加掛載（`/mnt/vendor/mi_product/`）；國行裝置強安全晶片未預置遠端設定；聯發科證明金鑰證書模板差異；SOTER 服務位於 `/product/app`、舊介面回傳空值，且聯發科 `ut_TEE` 未認證簽章會回傳快取的非零硬體指紋標識 | 擴充廠商唯讀疊加白名單；以無證明活體探測識別「未預置」；豁免合法模板差異；生物認證依 VINTF HAL 家族雙向校對安全環境標識，放行非高通原廠已驗簽的快取指紋回執並忽略舊介面空值，同時將 `/product/app` 納入三行程視野差分 |
| **Samsung / vivo / Huawei / Pixel** | 三星擴展安全屬性；跨分區廠商補丁級別合法落後；華為無 GMS 裝置使用自有根證書；Google 舊根證書過期 | 放行三星擴展屬性；僅做同分區補丁比對；識別華為根證書；遵循 Google 舊根證書過期豁免規則 |
| **LineageOS／原生無 SOTER 的 ROM** | 未整合生物認證硬體金鑰服務；部分 ROM 金鑰庫回傳空異常訊息 | 生物認證檢測安全降級為「不可用」；原生層對空字串做防護以避免閃退 |

---

## 五、建置、測試與驗證指南（Windows PowerShell）

```powershell
# 執行全部 Kotlin JVM 單元測試（44 項）
.\gradlew.bat :app:testDebugUnitTest

# 執行完整 Release Lint 靜態檢查（0 錯誤門禁）
.\gradlew.bat :app:lintRelease

# Debug 建置（無需本地簽章檔）
.\gradlew.bat :app:assembleDebug

# Release 建置（先複製 keystore.properties.example 為 keystore.properties）
.\gradlew.bat :app:assembleRelease
```

### 編譯獨立原生命令行工具與原生單元測試（`hb_cli` / `hb_unit_tests`）

透過 CMake 開啟 `-DHB_BUILD_NATIVE_TOOLS=ON`（強制 `-DANDROID_STL=none`，可切換 `arm64-v8a` / `armeabi-v7a` / `x86_64`）：

```powershell
$sdk   = "$env:LOCALAPPDATA\Android\Sdk"
$cmake = "$sdk\cmake\3.31.6\bin\cmake.exe"
$ninja = "$sdk\cmake\3.31.6\bin\ninja.exe"
$ndk   = "$sdk\ndk\27.3.13750724"

& $cmake -S ".\app\src\main\cpp" -B ".\build-cli\arm64-v8a" -G Ninja `
  -DCMAKE_MAKE_PROGRAM="$ninja" `
  -DCMAKE_TOOLCHAIN_FILE="$ndk\build\cmake\android.toolchain.cmake" `
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 `
  -DANDROID_STL=none -DHB_BUILD_NATIVE_TOOLS=ON

& $cmake --build ".\build-cli\arm64-v8a" --target hb_cli hb_unit_tests
```

> [!NOTE]
> 自 `v2.6.0` 起，外部 Intent 自動觸發掃描並落盤（`auto_run`）僅於 **Debug 建置**（`BuildConfig.DEBUG`）生效，Release 建置已預設關閉。

```powershell
# 透過 ADB 於 Debug 建置觸發單項或全量掃描（結果匯出至 latest_report.json / latest_report.md）
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe A9,D6 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true"
```

---

## 六、參考規範與資料來源

詳見 [docs/REFERENCES_AND_SOURCES.zh-TW.md](docs/REFERENCES_AND_SOURCES.zh-TW.md)。
