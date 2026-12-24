<div align="center">

# 🍯 Honeypot Detector (`v2.4.8`)

**面向 Android 13–18 無 Root 沙盒的確定性蜜罐探針與系統完整性研究框架**

[简体中文](README.md) · [English](README.en.md) · **繁體中文** · [日本語](README.ja.md)

[![Android](https://img.shields.io/badge/Android-13%E2%80%9318%20(API%2033%E2%80%9338)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Architecture](https://img.shields.io/badge/Arch-ARM64--v8a-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Sandbox](https://img.shields.io/badge/Sandbox-Non--Root%20%C2%B7%20Seccomp%3D2-0B57D0?style=flat-square)](#一整體架構與零污染流水線)
[![UI](https://img.shields.io/badge/UI-Material%203%20Expressive%20%C2%B7%20EN%2FZH%20%C2%B7%20DayNight-D97706?style=flat-square)](#三用戶端體驗與結構化分析報告)
[![Probes](https://img.shields.io/badge/Probes-52%20Honeypot%20Invariants-126B56?style=flat-square)](#二4-大技術域與-52-項探針全景矩陣)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)
[![Attribution](https://img.shields.io/badge/Generated%20by-Gemini%20Neon%20(Research%20Only)-8B5CF6?style=flat-square)](#重要免責與來源聲明)

</div>

---

## 重要免責與來源聲明

> **本專案程式碼、架構設計與技術文件均由 Gemini Neon 生成，僅供 Android 系統安全機制、底層完整性校驗原理與跨廠商相容性工程研究學習參考，不代表任何正式、商業或生產級別的檢測能力，亦不構成對任何裝置、系統或應用執行環境的安全背書。** 請勿將本專案直接用於生產風控、合規認證或任何違反當地法律法規與平台協議之用途。

---

## 專案亮點

- **零特權沙盒邊界**：嚴格執行於一般 `u:r:untrusted_app_*`（`Seccomp=2`、零 Root、零特殊權限；全部 52 項探針全程離線零聯網，`INTERNET` 僅供設定頁手動拉取 `update.json` 且強制 HTTPS + GitHub 網域白名單），搭配 Android 12+ `dataExtractionRules` 防止哨兵跨機遷移，相容 Android 13–18（含 Android 17 QPR3 `ADB_ENABLED` 脫敏）、4KB / 16KB 頁大小與 ARMv8–v9（PAC/TBI/MTE/BTI）。
- **52 項中性化蜜罐不變量**：捨棄脆弱的套件名／路徑黑名單與高雜訊全域計時側信道，涵蓋 **硬體證明與金鑰協議（含 `A10` 特徵閉環與包裝匯入差分、`A11` 離線整合官方 `Tencent/soter` `:soter-core` 協議 `S1–S11` 及跨 `C3`/`C5`/`D2` 聯合反隱藏閉環）**、**執行時、行程空間與系統服務（含 `B6` `SECCOMP_RET_USER_NOTIF` 主動切換鎖步、`B14` 1.5s 封頂與 `B15` 早期 `task_io_accounting`）**、**掛載拓撲與檔案系統（含 `C3 V1` EROFS 位元組記帳、EROFS/EXT4 `st_nlink` 與 `getdents64→statx(-ENOENT)`）**，以及 **內核底座與安全策略** 4 大技術域，全部 52 項探針標題與介面標識均採中性異常描述，每項均輸出完整 `rawEvidence` JSON。
- **離線證書鏈、Keystore2 與生物認證協議深度校驗**：內建 2016–2026 Google 官方硬體根（含 PQC CA1）與行程快取 **1,822 筆 Google 官方 CRL**、嚴格邊界 CBOR 解碼 RKP `ProvisioningInfo (OID .30)`、API 36+ `KeyStoreManager MODULE_HASH` DER `Modules` ↔ `/apex/apex-info-list.xml` 閉環、**6 態 `NATIVE_GREEN / SPOOFED_GREEN (eGreen) / FORCED_OR_SPLIT_ORANGE (fOrange)`** 判別、直連 `libbinder_ndk` 的 **`A9+`** 與 **`A10`**（`getKeyEntry` + `SecureKeyWrapper` 差分），以及 **`A11`** 官方 `:soter-core` + 純大數 RSASSA-PSS 生物認證硬體金鑰協議與 TA/ATTK 存活性閉環。
- **現代 Material 3 Expressive 用戶端**：導入 `HoneypotViewModel + StateFlow` 並發提速與旋轉狀態保留、蜜罐向量自適應圖示、精簡摺疊卡片展開零截斷取證表、自動跟隨系統中英雙語（52 項中性探針 + Android 13+ 單應用語言入口）、三檔深淺色與動態取色、設定頁手動 `update.json` 更新檢查（一鍵複製完整 SHA-256），以及背景執行緒經 `FileProvider` 匯出結構化 `.md` 分析報告。

---

## 一、整體架構與零污染流水線

為避免探針之間互相擾動行程頁表、`smaps` CoW 髒頁、Bionic Linker 堆積、`atexit` 回呼表或硬體 KeyMint 操作槽位，`v2.4.8` 採用 **6 階段「歸攏式靜態快照 + 分段式隔離挑釁」流水線（Phase 0 → Phase 5）**，並於 Phase 0–1 快照完成後並發扇出獨立引擎大幅縮短總耗時：

- **Phase 0（歸攏式零污染快照）**：全走 ARM64 raw `svc #0` 凍結 `smaps`/`maps`/`auxv`/`mountinfo`/`fd`/`dl_iterate_phdr`/`property_info`，消費 `B1`、`B3`、`B4`、`B10`、`B12`、`C6+`（含 Zygote 零髒頁↔磁碟 `pread64`）、`D3+`、`D6 (J6/J7)`，隨後 Phase 0b 執行 32MB 核心庫 `.text` 比對與全量 GOT/`GLOB_DAT` 審計（`B5+`）。
- **Phase 1（歸攏式有界只讀 VFS 遍歷）**：單次 `getdents64` + `statx(ALL|MNT_ID|MNT_ID_UNIQUE)` + 高危熱點檔／目錄 + `statfs` + `O_PATH fdinfo/statfs` 消費 `C1+`、`C3+`（含 `V1` EROFS 位元組記帳與 `statx(-ENOENT)`）、`C5`、`C7`、`C8`。
- **Phase 2（歸攏式 KeyMint 矩陣與 ART/PMS 審計）**：消費 `A1`、`A2`、`A3`、`A7`、`A8+`、`B7`、`B8+`、`B8A`。
- **Phase 3（分段式中低副作用單點挑釁）**：`A4`、`B11`、`C2`（零 `malloc`）、`C4`、`C9`（`inotify fdinfo`）、`B6`（含 `SECCOMP_RET_USER_NOTIF` 主動切換鎖步）、`D2S`。
- **Phase 4（分段式高副作用強隔離）**：KeyMint 串行 `A6 → A5 → A9+ → A10`；`D4`、`D1A`、`D5`（零 `malloc`）、`B14`（4 對 ABBA 階躍 + 1.5s 硬封頂）各自執行於獨立可拋棄 `fork()` 子行程。
- **Phase 5（分段式跨行程隔離對照，非主執行緒 IPC）**：`A11` 生物認證硬體金鑰協議（官方 `:soter-core` + `S1–S11` + `C3/C5/D2` 聯合反隱藏）、短命無 UI `:probe_b2`（`B2`）、等長 46B 早期 `task_io_accounting`（`B15`）與 `AppZygote` + `IsolatedProcess`（`B9`、`B13`、`D1`、`D2+` 含 `/system_ext/app`）。

---

## 二、4 大技術域與 52 項探針全景矩陣

> 完整逐項原理與內核原始碼依據請參閱：[docs/ARCHITECTURE_AND_PROBES.zh-TW.md](docs/ARCHITECTURE_AND_PROBES.zh-TW.md)。

### 域 A：TEE / KeyMint / Keystore2 證書鏈與硬體金鑰協議（`A1–A11`，14 項探針）

| 編號 | 探針 ID | 階段 | 核心不變量與蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **A1** | `att_attest_key_split` | P2 | `PURPOSE_ATTEST_KEY` 同 TEE 雙引擎一致性、混合用途與跨級簽發負向校驗（相容聯發科 KeyMint 3.0 模板） |
| **A2** | `att_chain_root` / `att_multikey_matrix` | P2 | Google 2016–2026 官方硬體根、逐級驗簽與 `AKI↔SKI`、Factory EC 簽 RSA、四維 StrongBox 聲明交叉與無證明活體探測 |
| **A3** | `att_der_structure` / `att_device_props_gpu` | P2 | 規範 ASN.1 DER 嚴格升序、`Tag 709/724`、`Tag 710–717` 靜默剝離檢測與無頭 Vulkan 實體 GPU `vendorID` 交叉 |
| **A4** | `att_binder_aidl` | P3 | `libbinder_ndk` 直連 `IKeystoreService/default` 與 TEE/StrongBox Stable AIDL 版本／雜湊同源與單例一致 |
| **A5 / A6** | `att_strongbox_limits` / `att_keymint_bounds` | P4 | StrongBox 禁區演算法與並發槽位；`0B`/`128B`/`129B`/`512B`/`4096B` 邊界、`setMaxUsageCount(1)`、`OAEP`/`X25519`/`Ed25519`/`ORIGIN_IMPORTED` |
| **A7** | `att_rot_vbmeta` / `att_sentinel_immutability` | P2 | `RootOfTrust` 雙向交叉、同分區 SPL、ROM 編譯時間因果律（`ro.build.date.utc` vs 證書補丁）、OMK 單空格屬性殘痕與持久哨兵金鑰 |
| **A8 / A9** | `att_rkp_crl_egreen` / `att_binder_lifecycle` | P2/P4 | **`A8+`** RKP CBOR、快取 1,822 筆 CRL、API 36+ DER `Modules` ↔ APEX 閉環與 6 態判別；**`A9+`** 合成句柄、異源異常鏈、`TAG_EARLY_BOOT_ONLY` `createOperation(-73)` 與無 TA Binder RTT 基線歸一化 |
| **A10 / A11** | `att_char_wrap_diff` / `biometric_key_protocol` | P4/P5 | **`A10`** 原生 `getKeyEntry()` 證書↔TEE 特徵閉環（`H1`/`H1b`）+ CTS `SecureKeyWrapper` 差分（`H3a`）+ `maxUsage=1` 差分（`H4a`）；**升級 `A11`** 整合官方 `Tencent/soter`（`:soter-core`，支援華為/榮耀 `CertSoterCore`、`BeforeTreble` 與 `Treble` `S9`）+ 純大數 RSASSA-PSS（`S1–S11`，含 Kinibi 零哨兵豁免、TA/ATTK 存活性 `S8`、HAL 重啟審計 `S10`、凍結／磁碟 APK 審計 `S11` 及 **聯合 `C3`/`C5`/`D2` 擊穿內核路徑屏蔽 + PMS 隱藏偽裝不支援**） |

### 域 B：執行時、行程空間與系統服務（`B1–B15`，19 項探針）

| 編號 | 探針 ID | 階段 | 核心不變量與蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **B1–B5** | `zygisk_smaps` / `linker_lifo` / `atexit` / `anon_elf` / `elf_*` | P0/P5 | 核心 ELF `r-xp`／`RELRO` 零髒頁 + ZN-4 影子備份 VMA、`:probe_b2` LIFO、`atexit` 安全讀與重壓實代數、VMA↔Linker 閉環 + ZN-3/ZN-5 + LSP-A2、`B5+` 32MB `.text` + 256 庫 GOT/`GLOB_DAT` + `dladdr` 入口核驗 |
| **B6–B8A** | `user_prio_consistency` / `debug_settings_install_src` / `multiservice_pkg_matrix` | P2/P3 | 無降權 `setpriority(-20)` + **新增 `SECCOMP_RET_USER_NOTIF` `voluntary_ctxt_switches` 1:1 鎖步不變量（`32/32` vs `0/0`）** + 錨點 UID、`Settings↔adbd` + `InstallSource`、`B8+` 跨服務可見性、`B8A` OEM `PackageManager` 父類鏈 + LSP-A1 `Resources()` 建構子突變 |
| **B9–B15** | `sepolicy_neverallow_audit` / `cfi_shadow_integrity` / `dex2oat_socket_audit` / `sigaction_ownership` / `isolated_profile_cgroup` / `prio_threshold_step` / `early_io_accounting` | P0/3–5 | `AppZygote` 策略與 CTS `neverallow`、`CFI Shadow` 零殘影、`@lsp_dex2oat`、`B12` 訊號處理器歸屬、`B13` `cgroup.events populated=1` 雙聯、`B14` 零 `malloc` 4 對 ABBA 跨閾值階躍（**新增 64 次標定與 1.5s 硬封頂**），以及 **`B15` 早期 `task_io_accounting` 三層自檢** |

### 域 C / D：VFS 元模組、Kasumi API 19、KernelSU 越獄模式與內核底座（`C1–C9` · `D1–D6`，19 項探針）

| 編號 | 探針 ID | 階段 | 核心不變量與蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **C1–C9** | `vfs_ro_metadata` / `vfs_ro_dirent` / `vfs_ro_mmap_w_ok` / `vfs_rename_boundary` / `vfs_mount_topology` / `vfs_global_residue` / `vfs_fdinfo_consistency` / `vfs_dir_lseek` / `vfs_inotify_fdinfo` | P0–3 | **`C1+/C3+`** 13 項高危熱點 + 合成 `0xC0000000` inode 越界 + 虛目錄 xattr + **新增 `C3 V1` EROFS 位元組記帳（`I1/I2/I3`）與 `getdents64→statx(-ENOENT)` 裂腦**、**`C6+`** Zygote 零髒頁首 4KB↔磁碟 `pread64`、**`C7`** `O_PATH fdinfo+statfs`、**`C8`** 只讀目錄 `lseek(SEEK_END/12)` + 線性 `d_off`，以及 **`C9`** `inotify fdinfo` 揭示底層 `sdev:ino` 與 `fhandle-bytes` 缺失 |
| **D1–D5** | `appzygote_selinux` / `cross_process_diff` / `selinux` / `prop_integrity` / `kernel_anchor` / `abi_oracle` / `apatch_truncate` | P0/3–5 | `J1` DAC `selinuxfs`、`J2` `AppZygote` 五維 `status` ABI、`D3+` 全量 150+ `prop_area` 空葉墓碑與物理偏移單調性、**`D2+` 三行程掛載 + 7 目錄 / 10 熱點檔案（含 `/system_ext/app`、`/product/app` 與雙分區 `SoterService.apk`）雜湊閉環**、`AT_ENTRY` + `[vdso]` + 綁核 `MIDR_EL1`、哨兵頁 + `execveat` 與零 `malloc` `__NR_truncate` |
| **D6** | `ksu_jailbreak_chronometer` | P0 | **`J6 + J7`（穿透 KSU 3.3.1 `selinux_hide` 與 `soft_restart_fix`）**：raw `newfstatat` 檢測 `/sys/fs/selinux/enforce` VFS `i_mtime` 越獄時間斷層（`J6` Tier 1），聯合 Bionic `prop_area` 審計 `init.svc.zygote`/`surfaceflinger`/`boot_completed` 軟重啟代際寫計數（獨立 `J7` Tier 2） |

---

## 三、用戶端體驗與結構化分析報告

- `HoneypotViewModel + StateFlow` 託管旋轉不遺失狀態；預設精簡摺疊卡片，展開無截斷呈現完整 `rawEvidence` 欄位表；支援跟隨系統中英雙語（52 項中性探針 + Android 13+ 單應用語言設定）、三檔深淺色 + Material You 動態取色、HTTPS 白名單手動檢查 [update.json](update.json)，以及背景執行緒經 `FileProvider` 一鍵匯出 `.md` 報告。

---

## 四、建置指令（Windows PowerShell）

```powershell
# Debug 建置
.\gradlew.bat :app:assembleDebug

# Release 建置（先複製 keystore.properties.example 為 keystore.properties）
.\gradlew.bat :app:assembleRelease
```

---

## 五、參考規範與資料來源

詳見 [docs/REFERENCES_AND_SOURCES.zh-TW.md](docs/REFERENCES_AND_SOURCES.zh-TW.md)。
