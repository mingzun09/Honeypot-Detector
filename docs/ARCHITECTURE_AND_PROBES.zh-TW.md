# Honeypot Detector v2.6 架構設計、蜜罐探針原理與相容性詳解

[简体中文](ARCHITECTURE_AND_PROBES.md) · [English](ARCHITECTURE_AND_PROBES.en.md) · **繁體中文** · [日本語](ARCHITECTURE_AND_PROBES.ja.md)

> **聲明**：本專案及其全部設計文件與實作均由 **Gemini Neon** 生成，**僅供安全研究與學習參考，不代表任何正式檢測能力**。
>
> **閱讀說明**：本文件每一項檢測皆以 App 內顯示的**中性檢測項名稱 + 展示標識**為標題，說明其檢測思路、關鍵校驗與相容降級。檢測只描述原生系統行為中不應出現的矛盾，不針對、也不點名任何特定工具。

---

## 一、自污染分析與 6 階段執行流水線

在無 Root 的一般應用沙盒中，多項檢測若無序混跑會產生嚴重的**自污染（Self-Pollution）**：

1. 先執行 `fork()` 或對磁碟 `.so` 執行 `mmap(PROT_READ)`，會擾動父行程頁表、`smaps` 寫時複製計數與記憶體映射佈局，污染後續記憶體類檢測；
2. 主行程內主動 `dlopen()` 會永久改變連結器已載入清單、`[anon:linker_alloc]` 空閒串列與髒頁；帶介面行程中的 Compose / Skia / Vulkan 也會提前佔用連結器槽位；
3. 對自身 UID 呼叫 `setpriority(PRIO_USER, my_uid, +10)` 會永久降低本行程排程優先權（改傳 `-20` 可在 `find_user()` 之後因權限不足回傳 `-EACCES`，達成零副作用等效觀測）；
4. 並發 `Signature.initSign()` 硬體槽位壓測若先於常規金鑰證明執行，會觸發安全晶片 LRU 驅逐並干擾正常金鑰操作。

因此 `v2.6.5` 在零 STL C++20 原生引擎 [hb_engine.cpp](../native-core/src/hb_engine.cpp)、[hb_snapshot.cpp](../native-core/src/hb_snapshot.cpp)、[hb_arch_syscall.hpp](../native-core/src/hb_arch_syscall.hpp) 與 [HoneypotViewModel.kt](../app/src/main/java/com/scdetector/app/HoneypotViewModel.kt) 中強制實施以下拓撲序（相容 `arm64-v8a`/`armeabi-v7a`/`x86_64`，零自污染）：Phase 0–1 先凍結現場，再以引擎級看門狗並發扇出獨立引擎，並配備 Native `fork()` 超時回收與系統 RKP 網路超時自適應 `setAttestKeyAlias` 硬體加速：

| 階段 | 模式 | 執行內容與隔離機制 | 消費的檢測項 |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 歸攏式 | 全部走 ARM64 直接系統呼叫（`svc #0`），最先凍結 `smaps` / `maps` / `auxv` / `mountinfo` / `fd` / `dl_iterate_phdr` / `property_info` | `B1`, `B3`, `B4`, `B5`（跳轉表／環境）, `B10`, `B12`, `C6`, `D3`, `D6` |
| **Phase 0b** | 歸攏式 | 快照凍結後比對核心系統庫磁碟程式碼段（上限 32MB，覆蓋完整 `libart.so`）並立即 `munmap` | `B5`（程式碼段） |
| **Phase 1** | 歸攏式 | 單次有界遍歷唯讀分區（`getdents64` + `statx` + `statfs` + `O_PATH` `readlink` / `fdinfo` / `statfs` + `lgetxattr` / `llistxattr` + 不限流熱點檔案／目錄 + 目錄 `lseek`） | `C1`, `C3`, `C5`, `C7`, `C8` |
| **Phase 2** | 歸攏式 | 一次產生標準金鑰矩陣並執行唯讀的執行時、套件管理與設定審計（吊銷清單與 VINTF 行程級快取） | `A1`, `A2`, `A3`, `A7`, `A8`, `B7`, `B8`, `B8A` |
| **Phase 3** | 分段式 | 低副作用單點檢測：`A4`、`B11`、`C2`（零 `malloc` 一次性子行程）、`C4`、`C9`、`B6`（含主動上下文切換鎖步）、`D2S` | `A4`, `B11`, `C2`, `C4`, `C9`, `B6`, `D2S` |
| **Phase 4** | 分段式 | 金鑰檢測串行 `A6 → A5 → A9 → A10`；`D4`、`D1A`、`D5`（零 `malloc`）、`B14`（綁 `CPU 0` ABBA + 64 次標定與 1.5s 硬封頂）各自於獨立一次性 `fork()` 子行程執行 | `A6`, `A5`, `A9`, `A10`, `D4`, `D1A`, `D5`, `B14` |
| **Phase 5** | 分段式 | 跨行程隔離與非同步通道（背景執行緒 IPC）：`A11`（主行程與隔離行程雙視角）、`:probe_b2`（`B2`）、名稱等長 46 位元組的早期行程（`B15`）、安裝會話與側載紀錄審計（`B16`）、與 `B16` 並發採樣之 5 路跨服務可見性與設定帳本（`B18`；`B17` 嚴格於 `B8`/`B16`/`B18` 採樣完成後執行以避免 PMS 競爭，再與 `B18` 跨通道提權），以及隔離孵化器 + 隔離行程（`B9` / `B13` / `D1` / `D2`） | `A11`, `B2`, `B9`, `B13`, `B15`, `B16`, `B17`, `B18`, `D1`, `D2` |

---

## 二、4 大技術域檢測原理解析

### 域 A：硬體證明與金鑰鏈（14 項）

- **`A1` 證明金鑰雙引擎一致性與跨級隔離（`att_attest_key_split`）**：部分軟體模擬方案對一般金鑰透傳真實硬體並重簽證書，但面對證明金鑰時無法匯出硬體私鑰，只能改用內建軟體引擎，因而在同一 TEE 內留下「兩套引擎」痕跡。對比 `K_norm` 與經 `setAttestKeyAlias` 簽出的 `K_child` 之驗簽、`BasicConstraints(cA=true)`（豁免聯發科 KeyMint 3.0 模板）、版本、`RootOfTrust`、`Tag 724` 與 `Tag 701` 層級，並確認混合用途與 TEE 跨級簽發 StrongBox 均被拒絕。
- **`A2` 硬體證書鏈簽章與信任根校驗（`att_chain_root`）**：內建 2016–2026 Google 官方硬體根（含後量子根）並逐級校驗 `AKI ↔ SKI`；識別華為無 GMS 自有根與小米 `-74` 未預置狀態。
- **`A2` 多金鑰矩陣與安全晶片聲明一致性（`att_multikey_matrix`）**：交叉核驗 `FEATURE_STRONGBOX_KEYSTORE`、廠商權限檔、VINTF 清單與 StrongBox 實際可達性（允許跨代版本）；校驗 TEE / StrongBox 中間證書隔離與長期 Factory EC 中間證書不得跨演算法簽發 RSA；以無證明活體探測區分「未預置遠端設定」與「損壞／軟體降級」。
- **`A3` 硬體證明 DER 結構與擴展欄位校驗（`att_der_structure`）**：自研嚴格 ASN.1 DER 解析器校驗 `AuthorizationList` 標籤升序與最短長度；接受位於 `softwareEnforced` 或 `hardwareEnforced` 的 32 位元組 `Tag 724`；Android ≤ 15 豁免 `Tag 709`。
- **`A3` 裝置屬性證明與實體 GPU 一致性（`att_device_props_gpu`）**：呼叫 `setDevicePropertiesAttestationIncluded(true)`，`-66` 時降級；**成功卻不含任何 Tag 710–717** 即為協議違背；並以無頭 `libvulkan.so` 取得真實 GPU `vendorID` 與品牌／型號交叉比對。
- **`A4` 原生金鑰庫 AIDL 中繼資料與句柄單例（`att_binder_aidl`）**：經 `libbinder_ndk` 傳送 `getInterfaceVersion (0x00ffffff)` 與 `getInterfaceHash (0x00fffffe)`，確認服務與 TEE / StrongBox 句柄同源，且 `getSecurityLevel(TEE)` 回傳同一單例。
- **`A5` 強安全晶片演算法禁區與硬體約束（`att_strongbox_limits`）**：要求 StrongBox 必須拒絕的演算法（RSA-4096 / X25519，EC P-384 為啟發式），於 `finally` 釋放全部暫時金鑰。
- **`A6` 金鑰證明協議邊界與單次使用約束（`att_keymint_bounds`）**：測試 `0B` / `128B` / `129B` 挑戰值邊界、`setMaxUsageCount(1)`、`X25519` 與 `ORIGIN_IMPORTED` 匯入邊界。
- **`A7` 信任根摘要與同源安全補丁一致性（`att_rot_vbmeta`）**：僅在同分區內核對補丁級別，比對信任根啟動金鑰／摘要與 `ro.boot.*` 屬性；證書補丁超前 ROM 編譯時間 90 天以上判為 Tier 2；`sys.usb.adb.disabled` 僅為空白字元（單一空格 `0x20`）判為 Tier 1（屬性改寫腳本殘痕）。
- **`A7` 持久化哨兵金鑰鏈不可變性監測（`att_sentinel_immutability`）**：首次執行產生 `hb_sentinel_v2` 並記錄證書鏈 SHA-256，之後每次比對並即時驗簽。
- **`A8` 遠端設定、證書吊銷與啟動態判別（`att_rkp_crl_egreen`）**：零依賴 CBOR 解碼 `ProvisioningInfo (OID .30)`；內建 1,828 筆官方吊銷快照（遵守舊根 `f92009e853b6b045` 非葉子過期豁免）；Android 16/17 以 `getSupplementaryAttestationInfo(MODULE_HASH)` 與 `Tag 724` 及 `/apex/apex-info-list.xml` 閉環；輸出 `NATIVE_GREEN` / `SELF_SIGNED_YELLOW` / `NATIVE_ORANGE` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)` / `FAILED_RED` 六態。
- **`A9` 金鑰庫操作句柄生命週期與異常鏈一致性（`att_binder_lifecycle`）**：合成操作句柄（`abort()` 後 `finish()` 回傳空訊息體 `-28`，Tier 1）、AOSP 從未出現的異源錯誤格式（Tier 1，已排除原生 `Update failed for AppUid(...)`）、`TAG_EARLY_BOOT_ONLY` 必返 `-73`（Tier 1）、以 Binder 往返基線歸一化的 AES-GCM 人工延遲地板（Tier 2），以及僅限高通的 17/35 槽位差分（Tier 2）。
- **`A10` 金鑰特徵閉環與包裝匯入差分（`att_char_wrap_diff`）**：`H1` / `H1b` 以 `getKeyEntry()` 解析底層硬體特徵並與證書及 EC / AES 特徵比對；`H3a` 執行 CTS `SecureKeyWrapper` 匯入差分；`H4a` 比較兩條路徑上 `setMaxUsageCount(1)` 的一致性。
- **`A11` 生物認證硬體金鑰協議與邊界校驗（`biometric_key_protocol`）**：離線整合官方 `Tencent/soter`（`:soter-core`，BSD-3-Clause），涵蓋證書模式、Treble 前與 Treble 實作；`S1` / `S1b` 純大數 RSASSA-PSS 驗簽與偽造特徵；`S2` 依固定優先序 VINTF HAL（含 `vendor.xiaomi.hardware.soterservice`）、AuthKey 驗簽與 challenge / UID 判定（高通拒簽 `-26`、聯發科 Trustonic 零指紋 `fid='0'` 及非高通原廠 `ut_TEE` 已驗簽快取數值 `fid` 均為正常，同時雙向攔截 HAL 與 `tee_n` 矛盾及高通未認證出簽）；`S3a` / `S3b` 參數邊界；`S4` 三端 `cpu_id` 閉環並自動正規化二進位與「ASCII 十六進位 + `\0`」編碼；`S5`–`S7` UID、簽章鏈與可見性閉環；`S8` TA 存活判定（舊介面回傳空值不計入）；`S9`–`S11` SDK 交叉核驗、HAL 服務狀態與凍結／磁碟 APK 審計；並與 `C3` / `C5` / `D2` / `B16` / `B18` 聯合，在服務遭隱藏偽裝「不支援」時升級為 Tier 1（`FROZEN_OR_HIDDEN`）。

### 域 B：執行時、行程空間與系統服務（24 項）

- **`B1` 核心共享庫髒頁、RELRO 與 BTI 完整性（`elf_smaps_relro_bti`）**：6 個 Zygote 預載核心庫 `r-xp` 零髒頁、`PT_GNU_RELRO` 零私有髒頁、ARMv9 BTI 與 `VmFlags: bt` 一致；並偵測 RELRO 匿名化伴隨同 inode 孤立 `---p` 影子備份映射。
- **`B2` 隔離行程連結器槽位分配與匿名頁校驗（`isolated_linker_alloc`）**：於無介面短命行程先後載入兩枚 16KB 空庫，觀察 `solist` 計數、LIFO 槽位回彈與匿名可執行頁。
- **`B3` 行程退出回呼表指標合法性與重壓實代數（`bionic_atexit_audit`）**：剝離 PAC / TBI / MTE 後校驗 24 位元組回呼條目全部落於已登記程式碼段，並依 `頁大小 / 24` 核驗 `recompact()` 規律。
- **`B4` 記憶體映射與連結器閉環及隱身映像審計（`vma_linker_closure`）**：真實 JIT 必須為 `MAP_SHARED` 並與同 inode 的 `/memfd:jit*` 成對；偵測未登記 ELF、抹頭三段聚類、特殊標籤匿名 TLS 頁、`"/jit-cache"` 幻影路徑、`mlock` 跳板與 4 頁髒 `---p` 陷阱映射（`mincore()` + 安全管道讀取）。
- **`B5` 核心共享庫程式碼段磁碟與記憶體一致性（`core_elf_text_audit`）**：核心庫 `.text`（上限 32MB）逐位元組比對。
- **`B5` 全量符號跳轉表與全域偏移表歸屬審計（`full_elf_got_audit`）**：審計至多 2,048 個庫的 `DT_RELA`/`DT_REL` `JUMP_SLOT` 與 `GLOB_DAT`（`STT_FUNC`），並以 `dladdr` 校驗關鍵包裝函式入口。
- **`B5` 行程句柄、匿名記憶體檔案與通訊端環境（`proc_fd_memfd_env`）**：唯讀密封的非 JIT `memfd` 與 `SO_PEERCRED uid == 0` 通訊端（Tier 2），並核驗內核匿名驅動句柄及偽裝真實路徑的匿名包裝句柄（`ANON_INODE_FS_MAGIC`／`st_rdev == 0`，Tier 1）。
- **`B6` 使用者行程優先權系統呼叫雙向一致性（`user_prio_consistency`）**：無降權 `setpriority(-20)` 雙向比對；並以 `voluntary_ctxt_switches` 鎖步識別使用者態通知攔截——原生 32 次呼叫增量為 `0`，被攔截時 `>= 28`（實機 `32/32` 對照 `getpid` 的 `0/0`）。
- **`B6` 核心存活系統錨點 UID 優先權查詢（`live_anchor_prio`）**：對必然存活的系統元件 UID 查詢優先權。
- **`B7` 系統除錯設定一致性與安裝來源簽章閉環（`debug_settings_install_src`）**：`ADB_ENABLED`（`call` / `query`）↔ `init.svc.adbd` ↔ `USB_STATE` 交叉與 `InstallSourceInfo` 簽章閉環；Android 17+ 原生脫敏時自動跳過。
- **`B8` 多系統服務套件可見性與清單單調性（`multiservice_pkg_matrix`）**：套件管理等價類、WebView 反查與桌面／媒體／輸入法／無障礙跨服務可見性。
- **`B8A` 執行時核心方法標記與建構子完整性（`runtime_method_ctor`）**：`Modifier.isNative` 翻轉與 `Resources()` / `TypedArray` 建構子 `PROTECTED` 突變。
- **`B8A` 系統服務 Binder 與管理器代理完整性（`service_binder_proxy`）**：沿 OEM `PackageManager` 父類鏈定位 `mPM` 並檢查 `ActivityThread.sPackageManager`。
- **`B8A` 類別載入器鏈與反射呼叫堆疊完整性（`classloader_stack_audit`）**：審計類別載入器層級與呼叫堆疊中的外來模組。
- **`B9` 全域 SELinux 策略類型與越權規則審計（`sepolicy_neverallow_audit`）**：於隔離孵化器動態解析 `selinuxfs`，識別非原廠專屬檔案類型與違反 CTS `neverallow` 的越權邊（`system_server:self execmem`、`system_server → apk_data_file execute`、`zygote:sys_chroot + nsfs`；排除原生 `zygote:self execmem`）。
- **`B10` 控制流完整性影子頁零殘影校驗（`cfi_shadow_integrity`）**：`mincore()` 僅掃描已駐留 `[anon:cfi shadow]` 頁，捕獲無任何已載入物件對應的永久 `0x0001` 殘影。
- **`B11` 編譯守護抽象通訊端與編譯參數異常（`dex2oat_socket_audit`）**：以 `dex2oat` 檔案 `stat()` 衍生抽象通訊端名，依 `EACCES` 與 `ECONNREFUSED` 差異判斷異常監聽；SELinux 禁止 `stat` 時降級。
- **`B12` 訊號處理器歸屬與備用訊號堆疊閉環（`sigaction_ownership`）**：唯讀查詢 5 種致命訊號處理器與 `sigaltstack`，經 `XPACLRI` 剝離 PAC 後確認皆落於已登記 `.so` 的 `PF_X` 段。
- **`B13` 隔離視角設定鏡像與活體行程一致性（`isolated_profile_cgroup`）**：讀取 `uid_<U>/cgroup.events` 的 `"populated 1"`（不採用會被卸載殘留誤導的 `st_nlink`），對 `getpriority` 回傳 `-ESRCH` 者 5ms 複核且須 `prioVisibleOther > 0`，嚴格區分選擇性隱藏與全域阻斷；並比對 `/data/misc/profiles/{cur,ref}` 與 `/data/user{,_de}`；無讀取權限或 Android 18 時降級。
- **`B14` 使用者優先權查詢跨閾值響應階躍異常（`prio_threshold_step`，Tier 2）**：零 `malloc` 子行程綁 `CPU 0`，64 次延遲標定與 1.5 秒硬超時，對 5 個不存在 UID 做 3 輪 4 對對稱 ABBA 採樣。
- **`B15` 行程早期讀寫記帳與通道自檢（`early_io_accounting`，Tier 2）**：於 `instantiateClassLoader()` 採樣 `task_io_accounting`（Release 包臨時 `PR_SET_DUMPABLE` 並還原），結合純 `ioctl` 零增量自校準、`signal->ioac` 守恆差與名稱等長行程的二進位短寫密度（平均 `<= 28` 位元組／次，2/2 輪冷啟複核）。
- **`B16` 安裝會話套件存在性與側載紀錄閉環審計（`pkg_installer_oracle`）**：零權限結合 `PackageInstaller` `MODE_INHERIT_EXISTING` 10 位元組無效負載校驗短路差異（三點自校準、單接收器 3 路並發、4.0s 預算、命中近鄰複核與系統錨點校準聯動 `A11`，零彈窗）、合規 `<queries>` 深鏈與打包結構多訊號審計（穿透改包名／重打包管理包，零誤報）及歐加系 `Settings.Secure.debug_package` 側載紀錄（致謝社群 Issue `#2`）。
- **`B17` 應用可見性時序與儲存中繼資料聯合審計（`pkg_visibility_correlator`，致謝社群 Issue `#3`）**：採無用戶端快取之公開 API `getPackageUid` / `getNameForUid` 繞過 `PropertyInvalidatedCache`（於 `B8`/`B16` 後執行消除 PMS 自競爭），結合 1A 定向高危包 MAD 自校準與 2×40 對交錯 ABBA 複核、1B 最多 96 個活體第三方 UID 單峰右尾離群檢驗（免疫原生 `AppsFilter` 誤報）、`/data/app` 檔案系統物理下界校驗及自校準外部儲存 `Android/{data,obb}` 交叉核驗（同包雙通道命中升級 Tier 1）。
- **`B18` 跨服務套件可見性與系統設定帳本審計（`cross_service_pkg_oracle`，致謝社群 Issue `#5`／靈感來源 AppVis）**：零權限、零 Hidden API 繞過整合 5 路自校準通道——Android 15+ 公開 SDK `LauncherApps#getAppMarketActivityIntent` 三點單例校準與粗暴 `null` Hook 偵測、修正 `android` 陽性對照之 AOSP DPMS 差分、門控 `QUERY_ALL_PACKAGES` 防原生誤報之 `DeviceIdle` 核驗、品牌門控 OEM 唯讀服務（ColorOS 實機驗證 `OplusActivityManager#isProcessRunning` 與 `ISecurityPermissionService` 穿透 HMA 5/5 檢出並聯動 `A11`，另覆小米／三星／vivo 公開權限庫／榮耀）及 41 項多品牌設定與原生屬性帳本（與 `B16`/`B17` 聯合印證時升級 Tier 1）。

### 域 C：掛載拓撲與檔案系統（9 項）

- **`C1` 唯讀分區中繼資料屬性與合成節點異常（`vfs_ro_metadata`）**：EROFS `(stx_attributes_mask & 0x100874) == 0x14`、`IMMUTABLE`、無 `BTIME` 與不可偽造的 `st_ctim`；依 `statfs()` 物理上限識別 `[0xC0000000, 0xFFFFFF00)` 合成節點號；捕獲 `llistxattr == 0` 卻有 `security.selinux` 的虛擬目錄。
- **`C2` 隔離子行程唯讀映射與寫入權限異常（`vfs_ro_mmap_w_ok`）**：`faccessat(W_OK)` 必返 `-EROFS`（重導時為 `-EACCES`），並比對映射後 `(dev, ino, path)`、`mincore`、`fstatfs` 與 `security.selinux`。
- **`C3` 唯讀目錄實體佈局與真實路徑異常（`vfs_ro_dirent`）**：`d_off` 上界與游標簽名、ASCII 字典序、`st_nlink == 2 + 子目錄數`（含唯讀 EXT4）、`d_ino == stx_ino`；**目錄位元組帳本**（`I1` 終偏移 `== st_size`、`I2` 雙語意校驗兼顧 Linux 6.0+ 逐項 `+12` 與舊版 4.19 回移／5.4–5.19 塊粒度及全機方言一致、`I3` 尾塊 `12 × n + Σlen(name)` 閉合）可抵抗大小與連結數偽造；`getdents64` 已列出卻 `statx` 回傳 `-ENOENT` 即為查找路徑遭隱藏；輸出 `soterAppDirAnom` 供 `A11` 聯合判定。
- **`C4` 跨掛載點重新命名邊界與暫時骨架目錄異常（`vfs_rename_boundary`）**：`renameat2 (276)` 同掛載恆返 `-EROFS`、隱藏子掛載返回 `-EXDEV`；並檢查 `tmpfs` 骨架目錄。
- **`C5` 掛載拓撲、掛載間隙與疊加掛載異常（`vfs_mount_topology`）**：四條件廠商唯讀疊加白名單、`STATX_MNT_ID` 與 `STATX_MNT_ID_UNIQUE` 後置掛載倒置、`mountstats` 僅 `ENOENT` 告警；記錄系統 `app` / SOTER 路徑遮蔽掛載（`soterMountAnom`）；`mnt_id` 間隔經廠商疊加與相鄰 `master:<N>` 傳播組豁免後僅作取證遙測（`holes` / `idaGapsSkipped` / `holeSample`），不單獨判疑。
- **`C6` 全域異常掛載殘留與預載頁內容異常（`vfs_global_residue`）**：非標準 `debugfs`、`/proc` 與 `/sys` 下的 `tmpfs` 遮蔽、Zygote 映射設備分裂與懶卸載孤立裝置號、`loop` 差集，以及至多 32 個零髒頁 Zygote 映射首 4KB 與磁碟 `pread64` 比對。
- **`C7` 句柄掛載標識與檔案系統中繼資料一致性（`vfs_fdinfo_consistency`）**：`/proc/self/fdinfo/<fd>` 的 `mnt_id` / `ino` 與 `statfs("/proc/self/fd/<fd>")` 及 `statx` 三方比對。
- **`C8` 唯讀目錄定位冪等性與游標序列異常（`vfs_dir_lseek`）**：連續 `lseek(SEEK_END)` 必須冪等、新開目錄 `lseek(12)` 不應為 `-EINVAL`、`d_off` 不應為線性 `1, 2, 3, 4`；即使呼叫方處於「偽裝視圖」作用域也會暴露。
- **`C9` 檔案事件監控底層裝置號與句柄異常（`vfs_inotify_fdinfo`）**：`inotify` fdinfo 的 `sdev` / `ino` / `fhandle-bytes` 須與 `statx` 及超級塊基線一致，且無合成節點號與 `-EOPNOTSUPP`。

### 域 D：內核底座與安全策略（8 項）

- **`D1` 隔離孵化器安全策略與狀態頁一致性（`appzygote_selinux_status`）**：`avd.seqno == status.policyload`（含 `>= 4` 對 `0` 的靜默熱重載脫節）、`enforce` 對齊、`SELINUX_MAGIC`、`st_size == 0`、`pread64(off=4)`、`mmap` 越界 `-EIO`、`mmap(RW)` / `mprotect(RW)` 被拒與 `VmFlags`；並控參探測次級 `selinuxfs` 端點與記錄 `sidtab` / `NETLINK_SELINUX` 遙測。
- **`D2` 多行程唯讀掛載與目錄視野差分異常（`tri_process_view_diff`）**：主行程、隔離孵化器與隔離行程三方比對唯讀掛載雜湊、7 個目錄（含 `/system_ext/app`、`/product/app`）與 10 個熱點檔案（含兩處 `SoterService.apk`）指紋，嚴格排除 `-EACCES`，輸出 `soterScopeSplit`。
- **`D2S` 安全強制模式與策略介面存取異常（`selinux_enforcing_audit`）**：以 `openat(O_RDONLY)` 探測 DAC 世界可讀的 `/sys/fs/selinux/{enforce,status,policyvers}`，能開啟即為寬容模式。
- **`D3` 系統屬性共享記憶體域與唯讀屬性竄改（`prop_area_integrity`）**：`property_info` 與磁碟 `*_property_contexts` 差集、12 項不可變 `ro.*` 寫入計數、`user` 建置 `ro.force.debuggable=1`、屬性區映射 `(deleted)` / inode 替換、經 RTC 校準的 `properties_serial` 相對 `ctime` 滯後、150+ 個 `prop_area` 刪除墓碑與物理分配單調性。
- **`D4` 行程入口錨點、內核版本與晶片標識一致（`kernel_entry_anchor`）**：`AT_ENTRY` 三源一致、`[vdso]` 版本對照 `uname()`、綁核讀取 `MIDR_EL1`。
- **`D1A` 內核系統呼叫 ABI 優先序與哨兵頁校驗（`kernel_abi_guard`）**：以 `PROT_NONE` 哨兵頁與 `execveat (281)` 驗證「先取路徑、後校驗旗標」順序，並在放行 `__NR_reboot` 時追加非同步訊號安全子行程驗證是否發生異常句柄注入。
- **`D5` 負長度截斷系統呼叫邊界行為異常（`abi_truncate_boundary`）**：僅於 AArch64 內核啟用（其他 ABI 降級「不可用」）；`__NR_truncate (45)` 原生在 `user_path()` 前即返 `-EINVAL`；依內核 `< 6.7`（Tier 1）與 `>= 6.7`（Tier 2）兩種模式偵測額外頁存取，全非同步訊號安全且零 `malloc`。
- **`D6` 策略節點時間戳斷層與服務軟重啟代際（`policy_timestamp_chronometer`）**：`/sys/fs/selinux/enforce` 修改時間相對其他策略節點與開機時間的斷層（Tier 1），以及 `init.svc.zygote` / `surfaceflinger` / `sys.boot_completed` 聯動 `crashrecovery.rescue_boot_count=0` 對照 `statsd` / `tombstoned` 的軟重啟代際（Tier 2）。

---

## 三、明確剔除的不可靠／不可達方案

- `openat2 (#437)`、`statmount (#457)`、`listmount (#458)`、`lsm_set_self_attr (#460)`、`add_key` / `keyctl`、`name_to_handle_at`（`Seccomp=2` 觸發 `SIGSYS`）；
- 一般應用直讀 `/sys/fs/selinux/status`、`/proc/version`、`/proc/keys`、`/proc/modules`、`/proc/net/unix`、`/data/adb/*`（SELinux `EACCES`）；
- 全域無定向時間側信道微基準、`uname` 強制含 `-ab`、單點 `st_blocks == 0`、單點 `first_api_level >= 34 && FACTORY` 及脆弱的套件名／路徑黑名單。
