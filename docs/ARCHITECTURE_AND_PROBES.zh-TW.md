# Honeypot Detector v2.1 架構設計、蜜罐探針原理與相容性詳解

[简体中文](ARCHITECTURE_AND_PROBES.md) · [English](ARCHITECTURE_AND_PROBES.en.md) · **繁體中文** · [日本語](ARCHITECTURE_AND_PROBES.ja.md)

> **聲明**：本專案及其全部設計文件與實作均由 **Gemini Neon** 生成，**僅供安全研究與學習參考，不代表任何正式檢測能力**。

---

## 一、自污染分析與 6 階段執行流水線

在無 Root `untrusted_app` 沙盒中，多個探針若無序混跑，會產生嚴重的**自污染（Self-Pollution）**：
1. 先執行 `fork()` 或對磁碟 `.so` 執行 `mmap(PROT_READ)`，會擾動父行程頁表、`smaps` CoW 計數與 VMA 佈局，污染後續 `B1`/`B4` 記憶體審計；
2. 主行程內主動 `dlopen()` 會永久改變 `solist`、`[anon:linker_alloc]` 空閒鏈結串列與髒頁，且帶 UI 行程中的 Compose/Skia/Vulkan 會提前消耗 Linker 槽位；
3. 對自身 UID 呼叫 `setpriority(PRIO_USER, my_uid, +10)` 會無權限需求地永久降低本行程排程優先權（改傳 `-20` 可在 `find_user()` 之後因權限不足回傳 `-EACCES`，達成零副作用等效觀測）；
4. 並發 `Signature.initSign()` 硬體槽位壓測若先於常規 KeyMint 認證執行，會觸發安全晶片 LRU 驅逐並干擾正常金鑰操作。

因此 `v2.1.1` 在 [hb_engine.c](../native-core/src/hb_engine.c)、[hb_snapshot.c](../native-core/src/hb_snapshot.c) 與 [MainActivity.kt](../app/src/main/java/com/scdetector/app/MainActivity.kt) 中強制實施以下拓撲序：

| 階段 | 模式 | 執行內容與隔離機制 | 消費探針 |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 歸攏式 | 全部走 ARM64 raw `svc #0`（繞過使用者態 `libc` Hook），最先凍結 `/proc/self/smaps`、`maps`、`auxv`、`mountinfo`/`mounts`/`mountstats`（記錄精確 `errno`）、`/proc/self/fd`、`dl_iterate_phdr`、`/dev/__properties__/property_info` | `B1`, `B3`, `B4`, `B5(GOT/Env)`, `C6`, `D3`, `D6` |
| **Phase 0b** | 歸攏式 | 於 Phase 0a 快照凍結後，再對核心系統 ELF 逐一 `mmap(PROT_READ)` 磁碟檔案比對 `.text` 並立即 `munmap` | `B5(.text)` |
| **Phase 1** | 歸攏式 | 重用 `mountinfo` 按只讀分區配額單次有界遍歷（`getdents64` + `statx` + `statfs` + `O_PATH readlink` + `lgetxattr`），同時收集代表性只讀樣本供 Phase 3 重用 | `C1`, `C3`, `C5` |
| **Phase 2** | 歸攏式 | 一次生成標準 KeyMint 金鑰矩陣（TEE EC×2 / RSA-2048 / StrongBox EC / `AttestKey` / `DeviceProps` / `K_sentinel`）並執行只讀 ART / PMS / Settings 審計 | `A1`, `A2`, `A3`, `A7`, `A8`, `B7`, `B8` |
| **Phase 3** | 分段式 | 低副作用單點挑釁：`A4`（Native `libbinder_ndk`）、`B11`（`@lsp_dex2oat` 抽象 Socket）、`C2`（一次性 `fork()` 子行程 `mmap` + `W_OK`）、`C4`（`renameat2`）、`B6`（`setpriority(-20)` + 錨點 UID）、`D2S`（SELinux 強制態） | `A4`, `B11`, `C2`, `C4`, `B6`, `D2S` |
| **Phase 4** | 分段式 | 高副作用強隔離：KeyMint 嚴格串行先 `A6` 後 `A5` 再 `A9`（`finally` 排空操作句柄並刪除臨時別名）；`D4`（`MIDR_EL1` 綁核）、`D1A`（`PROT_NONE` 哨兵頁 + `SIGSYS`）、`D5`（32MB 冷頁 + `__NR_truncate`）各自執行於獨立一次性 `fork()` 子行程 | `A6`, `A5`, `A9`, `D4`, `D1A`, `D5` |
| **Phase 5** | 分段式 | 跨行程隔離：`B2` 在短命無 UI 行程 `:probe_b2` 中執行並於 `onUnbind` 結束；`B9`/`D1`/`D2` 在系統合法的 `AppZygote`（`u:r:app_zygote:s0`）與 `IsolatedProcess`（`u:r:isolated_app:s0`）中執行 | `B2`, `B9`, `D1`, `D2` |

---

## 二、4 大技術域探針原理解析

### 域 A：TEE / KeyMint / Keystore2 完整性（`A1–A9`）

- **`A1`（`PURPOSE_ATTEST_KEY` 雙引擎一致性與跨級隔離）**：對比同一 TEE 內常規 `K_norm` 與 `setAttestKeyAlias("K_attest")` 簽出之 `K_child` 的驗簽、`BasicConstraints(cA=true)`（相容聯發科 KeyMint 3.0 模板）、`keymasterVersion`/`attestationVersion`、`RootOfTrust`、`Tag 724` 與 `Tag 701` 層級；並驗證混合用途 `PURPOSE_ATTEST_KEY | PURPOSE_SIGN` 與 TEE 跨級簽發 StrongBox 均被硬體拒絕。
- **`A2`（證書鏈密碼學、RFC 5280 `AKI↔SKI`、四維 StrongBox 與跨演算法簽發）**：內建 2016–2026 Google 官方硬體根（含 PQC CA1）並豁免華為無 GMS CBG Root 與小米 `-74`；嚴格校驗逐級 `AKI↔SKI`、四維 StrongBox 聲明交叉與無證明 StrongBox 活體探測（區分國行未預置 RKP StrongBox 與損壞／軟體降級），並禁止長期 Factory EC 中間證跨演算法簽發 RSA 葉子。
- **`A3`（規範 DER、`Tag 709/724`、`Tag 710–717` 與 Vulkan 實體 GPU 交叉）**：嚴格驗證 ASN.1 DER 標籤遞增與最短長度編碼、32 位元組 `Tag 724`、`setDevicePropertiesAttestationIncluded(true)` 靜默剝離檢測與多分割區屬性比對，並透過無頭 `libvulkan.so` 核驗實體 GPU `vendorID`。
- **`A4`（Native `libbinder_ndk` `IKeystoreService` Stable AIDL 審計）**：透過 `dlsym` 呼叫 `getInterfaceVersion (0x00ffffff)` 與 `getInterfaceHash (0x00fffffe)`，驗證服務與 TEE/StrongBox 句柄版本、SHA-1 雜湊同源且 `getSecurityLevel(TEE)` 返回單例。
- **`A5` & `A6`（KeyMint 協議邊界與 StrongBox 硬體約束）**：`A6` 測試 `0B`/`128B`/`129B`/`512B`/`4096B` 邊界、`setMaxUsageCount(1)`、`RSA-OAEP`+`MGF1`、`X25519`/`Ed25519` 與 `ORIGIN_IMPORTED`；`A5` 測試 StrongBox 禁區演算法（P-384 / RSA-4096 / X25519）與 8 路並發 LRU 槽位驅逐。
- **`A7`（`RootOfTrust` 同源補丁、時間因果律與持久化哨兵 `K_sentinel`）**：同分區核對 `osPatchLevel`/`bootPatchLevel`/`vendorPatchLevel`；新增時間因果律（證書補丁超前 `max(ro.build.date.utc, ro.vendor.build.date.utc)` 超過 90 天觸發 Tier 2）與 `sys.usb.adb.disabled` 單空格 `0x20` 檢測（Tier 1 命中 OMK `service.sh`），並透過持久金鑰 `hb_sentinel_v2` 監測靜默 ReAttest 竄改。
- **`A8`（RKP `ProvisioningInfo` CBOR + Google 官方 CRL + API 36 `MODULE_HASH` + 6 態判別）**：零相依 CBOR 解碼 RKP `OID .30`、離線核驗 1,822 筆 Google CRL（含 `f92009e853b6b045` 豁免）、結合 `vintfRkpTee == false` 識別靜態 `omk-local-rkp` 過期鏈、API 36+ `KeyStoreManager MODULE_HASH` SHA-256 閉環，輸出 6 態 `NATIVE_GREEN / eGreen / fOrange`。
- **`A9`（Keystore2 合成句柄與異常鏈蜜罐預言機 — `OMK-1`/`OMK-2`/`OMK-4`/`OMK-5`）**：
  - `OMK-1`（Tier 1）：對 EC-P256 `IKeystoreOperation` 執行 `abort()` 後再呼叫 `finish()`，捕獲 OMK `injector` 合成載體短路回傳的空異常體 `EX_SERVICE_SPECIFIC(-28)`（附 `getMissRawLen >= 20` 護欄）；
  - `OMK-2`（Tier 1）：觸發 `getKeyEntry`/`deleteKey` 與 `importWrappedKey(blob=null)` 協議錯誤，擷取 AOSP 歷史上從未出現的 `keystore2/src/db.rs` 與 `alias_present=... blob_present=...`（已剔除 Android 16/17 原生 `Update failed for AppUid(...)`）；
  - `OMK-4`（Tier 2）：直連 15×16B `AES-128-GCM update()` 捕獲 `ta_operation_delay_ms = [9, 21]` 人工延遲地板；
  - `OMK-5`（Tier 2，高通 SoC 門控）：於高通 `0x5143` + `kmVer=100` 執行 17 槽與 `TAG_MIN_SECONDS_BETWEEN_OPS` 差分。

### 域 B：Zygisk Next / LSPosed / Bionic Linker / ART / 遠端 `system_server`（`B1–B11`）

- **`B1`**：6 個 Zygote 預載核心 ELF `r-xp`/`PT_GNU_RELRO` 零髒頁、ARMv9 BTI 一致性與 **ZN-4 RELRO 匿名化 + 同 inode 孤立 `---p` 影子備份 VMA**。
- **`B2`**：短命無 UI `:probe_b2` 載入兩枚純 C 16KB 空庫，觀測 `LinkerBlockAllocator` LIFO 空洞與純匿名可執行頁。
- **`B3`**：`[anon:atexit handlers]` 24B 回呼指標合法性（剝離 PAC/TBI/MTE）與 `_ZL7g_array` 重壓實代數。
- **`B4` & `B5`**：VMA↔Linker 三向閉環、反偽裝 ART JIT、隱身 ELF、**ZN-3 `[anon:zn_tls_alloc]`/`"LMA\x01"`**、**ZN-5 `"/jit-cache"`**、**LSP-A2 `mlock` 跳板 + 4 頁髒 `---p` 陷阱 VMA**；Phase 0b `.text` 逐位元組比對、全量 256 庫 GOT 審計、密封 `memfd` 與 `SO_PEERCRED uid==0`。
- **`B6` / `B7` / `B8`**：無降權 `setpriority(-20)` + 存活錨點 UID；`Settings↔adbd` 裂腦與 `InstallSourceInfo` 簽名閉環；PMS 等價類、WebView 反查、ART `Modifier.isNative` 與 **LSP-A1 `Resources()` 建構子 `PROTECTED` 突變**。
- **`B9`（`ZN-1` + `LSP-B2`）**：`AppZygote` 動態解析 `selinuxfs` 探測 `unshare_lock_file`、`lsposed_file` 及違反 CTS `neverallow` 的全域越權邊（排除原生 AOSP `zygote:self execmem`）。
- **`B10`（`ZN-2`）**：動態頁長 `mincore()` 掃描已駐留 `[anon:cfi shadow]` 頁，捕獲永久殘留 `0x0001` 孤立顆粒（穿透 ZN 內建連結器自卸載）。
- **`B11`（`LSP-B1` + `LSP-B3`）**：衍生 `@lsp_dex2oat<stat_hex>` 利用 `EACCES` vs `ECONNREFUSED` 優先序（Android 16/17 禁止 `stat` 時優雅降級 `UNAVAILABLE`），輔以 `dalvik.vm.dex2oat-flags`。

### 域 C / D：VFS 元模組、KernelSU 越獄模式與內核底座（`C1–C6` · `D1–D6`）

- **`C1`–`C6`**：純 EROFS `statx` 掩碼 `0x14`/`IMMUTABLE`/`!BTIME`/`st_ctim`、子行程 `mmap+W_OK`、EROFS `getdents64` 与 `O_PATH d_path`、`renameat2` `-EXDEV`、四條件 OEM 只讀 Overlay 白名單、Linux 6.8+ `STATX_MNT_ID_UNIQUE` 後置掛載倒置與全域 `debugfs`/`tmpfs` 殘痕。
- **`D1`–`D5`**：`AppZygote` `selinuxfs` 五維 `status` ABI 與三行程掛載雜湊閉環、`property_info` 差集與 `ro.*` `serial`、`AT_ENTRY` + 三段 `[vdso]` + `MIDR_EL1`、哨兵頁 + `execveat(281)` 與 APatch `__NR_truncate(45)`。
- **KernelSU 越獄模式專項增強（`J1–J7`）**：
  - `J1 (D2S)`：`openat(O_RDONLY)` 探測 DAC 世界可讀 `selinuxfs` 確定性捕獲 Permissive；
  - `J2 (D1)`：`avd.seqno == status.policyload`（含 `avd.seqno >= 4 && status.policyload == 0` 靜默策略熱修脫節）；
  - `J3 (D3)`：`ro.boot.selinux=permissive` 與 `prop_area` 空葉墓碑；
  - `J4 (D2)`：三行程只讀掛載雜湊閉環；
  - `J5 (C5)`：`STATX_MNT_ID_UNIQUE` 後置掛載時間箭頭倒置；
  - **`J6 / J7 (D6, `ksu_jailbreak_chronometer`)`**：穿透 KernelSU `v3.3.1+` `selinux_hide` 與 `soft_restart_fix`：raw `newfstatat` 檢測 `/sys/fs/selinux/enforce` VFS `i_mtime` 相對 `class`/`booleans`/`policy` 與 `boot_epoch` 的越獄時間斷層（`J6`），聯合 Bionic `prop_area` 審計 `init.svc.zygote`（`cnt >= 3`）+ `init.svc.surfaceflinger`（`cnt >= 3`）+ `sys.boot_completed`（`cnt >= 1`）對比未重啟 `statsd`/`tombstoned`（`cnt == 0`）的軟重啟代際指紋（`J7`）。

---

## 三、明確剔除的不可靠／不可達方案

- `openat2 (#437)`、`statmount (#457)`、`listmount (#458)`、`lsm_set_self_attr (#460)`、`add_key`/`keyctl`、`name_to_handle_at`（`Seccomp=2` 觸發 `SIGSYS`）；
- 一般 `untrusted_app` 直讀 `/sys/fs/selinux/status`、`/proc/version`、`/proc/keys`、`/proc/modules`、`/proc/net/unix`、`/data/adb/*`（SELinux `EACCES`）；
- 全域無定向時間側信道微基準、`uname` 強制含 `-ab`、單點 `st_blocks == 0`、單點 `first_api_level >= 34 && FACTORY` 及脆弱套件名／路徑黑名單。
