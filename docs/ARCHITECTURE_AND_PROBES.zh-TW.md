# Honeypot Detector v2.4 架構設計、蜜罐探針原理與相容性詳解

[简体中文](ARCHITECTURE_AND_PROBES.md) · [English](ARCHITECTURE_AND_PROBES.en.md) · **繁體中文** · [日本語](ARCHITECTURE_AND_PROBES.ja.md)

> **聲明**：本專案及其全部設計文件與實作均由 **Gemini Neon** 生成，**僅供安全研究與學習參考，不代表任何正式檢測能力**。

---

## 一、自污染分析與 6 階段執行流水線

在無 Root `untrusted_app` 沙盒中，多個探針若無序混跑，會產生嚴重的**自污染（Self-Pollution）**：
1. 先執行 `fork()` 或對磁碟 `.so` 執行 `mmap(PROT_READ)`，會擾動父行程頁表、`smaps` CoW 計數與 VMA 佈局，污染後續 `B1`/`B4` 記憶體審計；
2. 主行程內主動 `dlopen()` 會永久改變 `solist`、`[anon:linker_alloc]` 空閒鏈結串列與髒頁，且帶 UI 行程中的 Compose/Skia/Vulkan 會提前消耗 Linker 槽位；
3. 對自身 UID 呼叫 `setpriority(PRIO_USER, my_uid, +10)` 會無權限需求地永久降低本行程排程優先權（改傳 `-20` 可在 `find_user()` 之後因權限不足回傳 `-EACCES`，達成零副作用等效觀測）；
4. 並發 `Signature.initSign()` 硬體槽位壓測若先於常規 KeyMint 認證執行，會觸發安全晶片 LRU 驅逐並干擾正常金鑰操作。

因此 `v2.4.7` 在 [hb_engine.c](../native-core/src/hb_engine.c)、[hb_snapshot.c](../native-core/src/hb_snapshot.c) 與 [HoneypotViewModel.kt](../app/src/main/java/com/scdetector/app/HoneypotViewModel.kt) 中強制實施以下拓撲序（Phase 0–1 原生快照完成後並發扇出獨立引擎，兼顧零自污染與 50%–70% 提速）：

| 階段 | 模式 | 執行內容與隔離機制 | 消費探針 |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 歸攏式 | 全部走 ARM64 raw `svc #0`，最先凍結 `smaps`/`maps`/`auxv`/`mountinfo`/`fd`/`dl_iterate_phdr`/`property_info` | `B1`, `B3`, `B4`, `B5(GOT/Env)`, `B10`, `B12`, `C6+`, `D3+`, `D6` |
| **Phase 0b** | 歸攏式 | Phase 0a 凍結後比對核心系統 ELF 磁碟 `.text`（上限升至 32MB 覆蓋完整 `libart.so`）並立即 `munmap` | `B5+(.text)` |
| **Phase 1** | 歸攏式 | 單次有界遍歷只讀分區（`getdents64` + `statx` + `statfs` + `O_PATH` `readlink`/`fdinfo`/`statfs` + `lgetxattr`/`llistxattr` + 非限流 13 熱點檔／目錄 + 目錄 `lseek`） | `C1+`, `C3+`, `C5`, `C7`, `C8` |
| **Phase 2** | 歸攏式 | 產生標準 KeyMint 金鑰矩陣（行程快取 CRL/VINTF、移除死金鑰）並執行只讀 ART / PMS / Settings 審計 | `A1`, `A2`, `A3`, `A7`, `A8+`, `B7`, `B8+`, `B8A` |
| **Phase 3** | 分段式 | 低副作用單點挑釁：`A4`、`B11`、`C2`（零 `malloc` `fork()`）、`C4`、`C9`（`inotify` `fdinfo`）、`B6`（含 `SECCOMP_RET_USER_NOTIF` 主動切換鎖步）、`D2S` | `A4`, `B11`, `C2`, `C4`, `C9`, `B6`, `D2S` |
| **Phase 4** | 分段式 | KeyMint 串行 `A6 → A5 → A9+ → A10`；`D4`、`D1A`、`D5`（零 `malloc`）、`B14`（綁 `CPU 0` ABBA 零 `malloc` + 64 次標定 1.5s 封頂）各自於獨立一次性 `fork()` 子行程執行 | `A6`, `A5`, `A9+`, `A10`, `D4`, `D1A`, `D5`, `B14` |
| **Phase 5** | 分段式 | 跨行程隔離（非主執行緒 IPC）：`A11`（生物認證硬體金鑰協議）、`:probe_b2`（`B2`）、等長 46B 早期 `task_io_accounting`（`B15`）與 `AppZygote` + `IsolatedProcess`（`B9`/`B13`/`D1`/`D2+`） | `A11`, `B2`, `B9`, `B13`, `B15`, `D1`, `D2+` |

---

## 二、4 大技術域探針原理解析

### 域 A：TEE / KeyMint / Keystore2 與生物認證硬體金鑰協議（`A1–A11`）

- **`A1`（`PURPOSE_ATTEST_KEY` 雙引擎一致性與跨級隔離）**：對比同一 TEE 內常規 `K_norm` 與 `setAttestKeyAlias("K_attest")` 簽出之 `K_child` 的驗簽、`BasicConstraints(cA=true)`（相容聯發科 KeyMint 3.0 模板）、`keymasterVersion`/`attestationVersion`、`RootOfTrust`、`Tag 724` 與 `Tag 701` 層級；並驗證混合用途 `PURPOSE_ATTEST_KEY | PURPOSE_SIGN` 與 TEE 跨級簽發 StrongBox 均被硬體拒絕。
- **`A2`（證書鏈密碼學、RFC 5280 `AKI↔SKI`、四維 StrongBox 與跨演算法簽發）**：內建 2016–2026 Google 官方硬體根（含 PQC CA1）並豁免華為無 GMS CBG Root 與小米 `-74`；嚴格校驗逐級 `AKI↔SKI`、四維 StrongBox 聲明交叉與無證明 StrongBox 活體探測（區分國行未預置 RKP StrongBox 與損壞／軟體降級），並禁止長期 Factory EC 中間證跨演算法簽發 RSA 葉子。
- **`A3`（規範 DER、`Tag 709/724`、`Tag 710–717` 與 Vulkan 實體 GPU 交叉）**：嚴格驗證 ASN.1 DER 標籤遞增與最短長度編碼、32 位元組 `Tag 724`、`setDevicePropertiesAttestationIncluded(true)` 靜默剝離檢測與多分割區屬性比對，並透過無頭 `libvulkan.so` 核驗實體 GPU `vendorID`。
- **`A4`（Native `libbinder_ndk` `IKeystoreService` Stable AIDL 審計）**：透過 `dlsym` 呼叫 `getInterfaceVersion (0x00ffffff)` 與 `getInterfaceHash (0x00fffffe)`，驗證服務與 TEE/StrongBox 句柄版本、SHA-1 雜湊同源且 `getSecurityLevel(TEE)` 返回單例。
- **`A5` & `A6`（KeyMint 協議邊界與 StrongBox 硬體約束）**：`A6` 測試 `0B`/`128B`/`129B`/`512B`/`4096B` 邊界、`setMaxUsageCount(1)`、`RSA-OAEP`+`MGF1`、`X25519`/`Ed25519` 與 `ORIGIN_IMPORTED`；`A5` 測試 StrongBox 禁區演算法（P-384 / RSA-4096 / X25519）與 8 路並發 LRU 槽位驅逐。
- **`A7`（`RootOfTrust` 同源補丁、時間因果律與持久化哨兵 `K_sentinel`）**：同分區核對 `osPatchLevel`/`bootPatchLevel`/`vendorPatchLevel`；新增時間因果律（證書補丁超前 `max(ro.build.date.utc, ro.vendor.build.date.utc)` 超過 90 天觸發 Tier 2）與 `sys.usb.adb.disabled` 單空格 `0x20` 檢測（Tier 1 命中 OMK `service.sh`），並透過持久金鑰 `hb_sentinel_v2` 監測靜默 ReAttest 竄改。
- **`A8+` / `A9+` / `A10` / `A11`**：`A8+` 新增 API 36+ `KeyStoreManager` DER `Modules` 與 `/apex/apex-info-list.xml` 閉環；`A9+` 整合合成句柄、異源異常鏈、`TAG_EARLY_BOOT_ONLY` `createOperation(-73)` 與 RTT 歸一化（並修復 LineageOS `AParcel_readString` `out==NULL` 閃退）；**`A10`** 直調原生 `getKeyEntry()` 驗證證書↔TEE 特徵（`H1`/`H1b`）+ CTS `SecureKeyWrapper`（`H3a`）+ `maxUsage=1` 差分（`H4a`）；**`A11`** 離線整合官方 `Tencent/soter`（`:soter-core`，支援 `CertSoterCore` / `BeforeTreble` / `Treble` `S9`）+ 純大數 RSASSA-PSS（`S1–S11`：含 Trustonic Kinibi 零哨兵 `fid='0'` 豁免、`S8` 硬件 TA/ATTK 存活性、`S10` HAL 重啟審計、`S11` 凍結／磁碟 APK 審計，以及 **聯合 `C3`/`C5`/`D2` 穿透內核路徑屏蔽/遮蔽掛載 + PMS 隱藏偽裝不支援**，海外與原生無 SOTER ROM 保持 0 誤報）。

### 域 B：執行時、行程空間與系統服務（`B1–B15`）

- **`B1`**：6 個 Zygote 預載核心 ELF `r-xp`/`PT_GNU_RELRO` 零髒頁、ARMv9 BTI 一致性與 **ZN-4 RELRO 匿名化 + 同 inode 孤立 `---p` 影子備份 VMA**。
- **`B2`**：短命無 UI `:probe_b2` 載入兩枚純 C 16KB 空庫，觀測 `LinkerBlockAllocator` LIFO 空洞與純匿名可執行頁。
- **`B3`**：`[anon:atexit handlers]` 24B 回呼指標合法性（剝離 PAC/TBI/MTE）與 `_ZL7g_array` 重壓實代數。
- **`B4` & `B5`**：VMA↔Linker 三向閉環、反偽裝 ART JIT、隱身 ELF、**ZN-3 `[anon:zn_tls_alloc]`/`"LMA\x01"`**、**ZN-5 `"/jit-cache"`**、**LSP-A2 `mlock` 跳板 + 4 頁髒 `---p` 陷阱 VMA**；Phase 0b `.text` 逐位元組比對、全量 256 庫 GOT 審計、密封 `memfd` 與 `SO_PEERCRED uid==0`。
- **`B6` / `B7` / `B8`**：無降權 `setpriority(-20)` + **新增零雜訊 `SECCOMP_RET_USER_NOTIF` `voluntary_ctxt_switches` 1:1 鎖步（`32/32` vs `0/0`）** + 存活錨點 UID；`Settings↔adbd`（相容 API 37+ 脫敏）與 `InstallSourceInfo` 簽名閉環；PMS 等價類、WebView 反查、ART `Modifier.isNative` 與 **LSP-A1 `Resources()` 建構子 `PROTECTED` 突變**。
- **`B9`（`ZN-1` + `LSP-B2`）**：`AppZygote` 動態解析 `selinuxfs` 探測 `unshare_lock_file`、`lsposed_file` 及違反 CTS `neverallow` 的全域越權邊（排除原生 AOSP `zygote:self execmem`）。
- **`B10`（`ZN-2`）**：動態頁長 `mincore()` 掃描已駐留 `[anon:cfi shadow]` 頁，捕獲永久殘留 `0x0001` 孤立顆粒（穿透 ZN 內建連結器自卸載）。
- **`B11`（`LSP-B1` + `LSP-B3`）**：衍生 `@lsp_dex2oat<stat_hex>` 利用 `EACCES` vs `ECONNREFUSED` 優先序（Android 16/17 禁止 `stat` 時優雅降級 `UNAVAILABLE`），輔以 `dalvik.vm.dex2oat-flags`。
- **`B12`（訊號處理器歸屬與 `sigaltstack` 審計，10 µs）** 與 **`B5+`/`B8+`/`B8A`**：只讀驗證 5 個致命訊號處理器均落於已註冊 `.so` `PF_X`（免疫 GPU/WebView）；`B5+` 擴至 32MB `.text` + `GLOB_DAT` + `dladdr` 入口驗證；`B8+`/`B8A` 補齊跨服務可見性與 OEM `PackageManager` 父類鏈遍歷。
- **`B13`（Tosya 確定性雙聯預言機 — `TSY-T1` + `TSY-T2`）**：徹底棄用會在 App 卸載／退出殘留空 `pid_*` 目錄誤報的 `lstat`/`st_nlink >= 3`，改為讀取 `uid_<U>/cgroup.events` `"populated 1"`（自身錨點校準 + 5ms 雙輪複核，無 `read` 權限或 Android 18 安全降級 `UNAVAILABLE`），並以 `prioVisibleOther > 0` 嚴格區分 Tosya 與全局 `fgetpriority`（交由 `B6` 歸因）；輔以 `IsolatedProcess` ART Profile 雙路徑比對（含 `curTmpfs` 防護）。
- **`B14`（用戶優先權查詢跨閾值響應階躍異常 — Tier 2）**：Phase 4 一次性零 `malloc` `fork()` 子行程綁 `CPU 0`，先驗 `otherAppVisible >= 2` 並執行 **64 次延遲標定（`> 8 µs` 快速退出）與 `1.5 s` 硬超時封頂**，再對 5 個驗證不存在（`-ESRCH`）UID 執行 3 輪 4 對對稱 ABBA 採樣。
- **`B15`（行程早期讀寫記帳與通道自檢 — Tier 2）**：於 `HbAppComponentFactory.instantiateClassLoader()` 搭配 `prctl(PR_SET_DUMPABLE, 1)` 臨時解鎖並還原，整合 ① 純 `ioctl` Binder 零增量自校準、② 內核 `signal->ioac` 已退出幽靈執行緒守恆差，以及 ③ 等長 `46/46` 行程名（`IoN` vs `IoI`）主執行緒雙向二進位短寫密度（`dR>=5 && dW>=4 && dWriteBytes==0 && avgW<=28 B/w`，2/2 輪新 PID 冷啟複核）。

### 域 C / D：VFS 元模組、Kasumi API 19、KernelSU 越獄模式與內核底座（`C1–C9` · `D1–D6`）

- **`C1+`–`C9`**：純 EROFS `statx` + **`KSM-T2`/`KSM-T3`**（EROFS/EXT4 `[0xC0000000, 0xFFFFFF00)` 合成 `ino`、純虛目錄 `llistxattr==0 && lgetxattr>0` 與 13 熱點檔／目錄）、`C3+`（新增 **`V1` O(1) 記憶體 EROFS 目錄位元組記帳 `I1/I2/I3`** 與 **`getdents64→statx(-ENOENT)` 只讀裂腦**）、零 `malloc` 子行程 `mmap+W_OK`、`renameat2` `-EXDEV`、64 位 `dev_t` 與 OEM Overlay 白名單、`STATX_MNT_ID_UNIQUE`、`C6+`（`KSM-T5` 32 個常駐零髒頁 Zygote VMA 首 4KB ↔ 磁碟 `pread64`）、`C7` `O_PATH` `fdinfo` 三方預言機、`C8`（目錄 `lseek(SEEK_END/12)` + 線性 `d_off`）與 `C9`（`inotify` `fdinfo` `sdev`/`ino`/`fhandle-bytes`）。
- **`D1`–`D5`**：`AppZygote` `selinuxfs` 五維 `status` ABI 與 **`D2+`**（三行程掛載雜湊閉環 + **`KSM-T6`** 7 目錄 + 10 熱點檔含 `/system_ext/app`、`/product/app` 與雙分區 `SoterService.apk` 三行程只讀視野差分，嚴格排除 `-EACCES` 並聯動 `A11`）、**`D3+` 後枚舉 150+ `prop_area` 空葉墓碑與物理偏移單調性**、`AT_ENTRY` + `[vdso]` + 綁核 `MIDR_EL1`、哨兵頁 + `execveat(281)` 與零 `malloc` APatch `__NR_truncate(45)`。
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
