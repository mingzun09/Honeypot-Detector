<div align="center">

# 🍯 Honeypot Detector (`v2.1.1`)

**面向 Android 13–18 無 Root 沙盒的確定性蜜罐探針與系統完整性研究框架**

[简体中文](README.md) · [English](README.en.md) · **繁體中文** · [日本語](README.ja.md)

[![Android](https://img.shields.io/badge/Android-13%E2%80%9318%20(API%2033%E2%80%9338)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Architecture](https://img.shields.io/badge/Arch-ARM64--v8a-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Sandbox](https://img.shields.io/badge/Sandbox-Non--Root%20%C2%B7%20Seccomp%3D2-0B57D0?style=flat-square)](#一整體架構與零污染流水線)
[![UI](https://img.shields.io/badge/UI-Material%203%20Expressive%20%C2%B7%20EN%2FZH%20%C2%B7%20DayNight-D97706?style=flat-square)](#三用戶端體驗與結構化分析報告)
[![Probes](https://img.shields.io/badge/Probes-43%20Deterministic%20Invariants-126B56?style=flat-square)](#二4-大技術域與-43-項探針全景矩陣)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)
[![Attribution](https://img.shields.io/badge/Generated%20by-Gemini%20Neon%20(Research%20Only)-8B5CF6?style=flat-square)](#重要免責與來源聲明)

</div>

---

## 重要免責與來源聲明

> **本專案程式碼、架構設計與技術文件均由 Gemini Neon 生成，僅供 Android 系統安全機制、底層完整性校驗原理與跨廠商相容性工程研究學習參考，不代表任何正式、商業或生產級別的檢測能力，亦不構成對任何裝置、系統或應用執行環境的安全背書。** 請勿將本專案直接用於生產風控、合規認證或任何違反當地法律法規與平台協議之用途。

---

## 專案亮點

- **零特權沙盒邊界**：嚴格執行於一般 `u:r:untrusted_app_*`（`Seccomp=2`、零 Root、零特殊權限；全部 43 項探針全程離線零聯網，`INTERNET` 僅供設定頁手動拉取 `update.json` 檢查更新），相容 Android 13–18、4KB / 16KB 頁大小與 ARMv8–v9（PAC/TBI/MTE/BTI）。
- **43 項確定性蜜罐不變量**：捨棄脆弱的套件名／路徑黑名單與高雜訊全域計時側信道，涵蓋 **TEE / KeyMint / RKP / CRL / OMK**、**Zygisk Next 1.5.x / LSPosed v2.2.x / Bionic / HMA-OSS**、**VFS / EROFS / 元模組**，以及 **KernelSU 越獄模式（`late-load` / `selinux_hide` / `soft_reboot` / `soft_restart_fix` / `prop_area`）** 4 大技術域，每項探針均輸出完整 `rawEvidence` JSON。
- **離線證書鏈深度校驗與 Keystore2 Binder 預言機**：內建 2016–2026 Google 官方硬體根（含 PQC CA1）與 **1,822 筆 Google 官方 CRL 離線快照**、零相依 RFC 8949 CBOR 解碼 RKP `ProvisioningInfo (OID .30)`、API 36+ `KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH)` 密碼學閉環、**6 態 `NATIVE_GREEN / SPOOFED_GREEN (eGreen) / FORCED_OR_SPLIT_ORANGE (fOrange)`** 判別，以及直連 `libbinder_ndk` 的 **`A9`** 合成句柄與異常鏈指紋預言機。
- **現代 Material 3 Expressive 用戶端**：全新蜜罐向量自適應圖示（含 Material You 單色圖示）、精簡摺疊卡片展開零截斷取證表、自動跟隨系統中英雙語（130 組介面資源 + 43 項探針標題）、三檔深淺色與動態取色、設定頁手動 `update.json` 更新檢查，以及經 `FileProvider` 一鍵匯出結構化 `.md` 分析報告。

---

## 一、整體架構與零污染流水線

為避免探針之間互相擾動行程頁表、`smaps` CoW 髒頁、Bionic Linker 堆積、`atexit` 回呼表或硬體 KeyMint 操作槽位，`v2.1.1` 採用 **6 階段「歸攏式靜態快照 + 分段式隔離挑釁」流水線（Phase 0 → Phase 5）**：

- **Phase 0（歸攏式零污染快照）**：全走 ARM64 raw `svc #0` 凍結 `smaps`/`maps`/`auxv`/`mountinfo`/`fd`/`dl_iterate_phdr`/`property_info`，消費 `B1`、`B3`、`B4`、`B10`、`C6`、`D3`、`D6 (J6/J7)`，隨後 Phase 0b 執行核心庫 `.text` 逐位元組比對與全量 GOT 審計（`B5`）。
- **Phase 1（歸攏式有界只讀 VFS 遍歷）**：單次 `getdents64` + `statx(ALL|MNT_ID|MNT_ID_UNIQUE)` + `statfs` + `O_PATH` 消費 `C1`、`C3`、`C5`。
- **Phase 2（歸攏式 KeyMint 矩陣與 ART/PMS 審計）**：消費 `A1`、`A2`、`A3`、`A7`、`A8`、`B7`、`B8`。
- **Phase 3（分段式中低副作用單點挑釁）**：`A4`、`B11`、`C2`、`C4`、`B6`、`D2S`。
- **Phase 4（分段式高副作用強隔離）**：KeyMint 串行 `A6 → A5 → A9`；`D4`、`D1A`、`D5` 各自執行於獨立可拋棄 `fork()` 子行程。
- **Phase 5（分段式跨行程隔離對照）**：短命無 UI `:probe_b2`（`B2`）與 `AppZygote (u:r:app_zygote)` + `IsolatedProcess`（`B9`、`D1`、`D2`）。

---

## 二、4 大技術域與 43 項探針全景矩陣

> 完整逐項原理與內核原始碼依據請參閱：[docs/ARCHITECTURE_AND_PROBES.zh-TW.md](docs/ARCHITECTURE_AND_PROBES.zh-TW.md)。

### 域 A：TEE / KeyMint / Keystore2 證書鏈（`A1–A9`，12 項探針）

| 編號 | 探針 ID | 階段 | 核心不變量與蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **A1** | `att_attest_key_split` | P2 | `PURPOSE_ATTEST_KEY` 同 TEE 雙引擎一致性、混合用途與跨級簽發負向校驗（相容聯發科 KeyMint 3.0 模板） |
| **A2** | `att_chain_root` / `att_multikey_matrix` | P2 | Google 2016–2026 官方硬體根、逐級驗簽與 `AKI↔SKI`、Factory EC 簽 RSA、四維 StrongBox 聲明交叉與無證明活體探測 |
| **A3** | `att_der_structure` / `att_device_props_gpu` | P2 | 規範 ASN.1 DER 嚴格升序、`Tag 709/724`、`Tag 710–717` 靜默剝離檢測與無頭 Vulkan 實體 GPU `vendorID` 交叉 |
| **A4** | `att_binder_aidl` | P3 | `libbinder_ndk` 直連 `IKeystoreService/default` 與 TEE/StrongBox Stable AIDL 版本／雜湊同源與單例一致 |
| **A5 / A6** | `att_strongbox_limits` / `att_keymint_bounds` | P4 | StrongBox 禁區演算法與並發槽位；`0B`/`128B`/`129B`/`512B`/`4096B` 邊界、`setMaxUsageCount(1)`、`OAEP`/`X25519`/`Ed25519`/`ORIGIN_IMPORTED` |
| **A7** | `att_rot_vbmeta` / `att_sentinel_immutability` | P2 | `RootOfTrust` 雙向交叉、同分區 SPL、ROM 編譯時間因果律（`ro.build.date.utc` vs 證書補丁）、OMK 單空格屬性殘痕與持久哨兵金鑰 |
| **A8** | `att_rkp_crl_egreen` | P2 | RKP `ProvisioningInfo (OID .30)` CBOR 解碼、1,822 筆 Google CRL、離線 `local_rkp` 無 VINTF 交叉、API 36+ `MODULE_HASH` 與 **6 態 `NATIVE_GREEN / eGreen / fOrange` 判別** |
| **A9** | `att_omk_binder_oracle` | P4 | 直連 `libbinder_ndk` 蜜罐：合成 `IKeystoreOperation` `abort()->finish()` 空異常體（`OMK-1`）、`keystore2/src/db.rs` 與 `importWrappedKey` 異源簽名（`OMK-2`）、15×16B `AES-GCM update()` 人工延遲地板（`OMK-4`）及高通 QTI 槽位／速率限制差分（`OMK-5`） |

### 域 B：Zygisk Next / LSPosed / Bionic / ART / HMA-OSS（`B1–B11`，15 項探針）

| 編號 | 探針 ID | 階段 | 核心不變量與蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **B1–B5** | `zygisk_smaps` / `linker_lifo` / `atexit` / `anon_elf` / `elf_*` | P0/P5 | 核心 ELF `r-xp`／`RELRO` 零髒頁 + ZN-4 影子備份 VMA、`:probe_b2` LIFO、`atexit` 重壓實代數、VMA↔Linker 閉環 + ZN-3/ZN-5 + LSP-A2 `mlock` 跳板、`.text` 逐位元組比對與全量 256 庫 GOT 審計 |
| **B6–B8** | `ksu_priority_inline` / `hma_*` / `zygisk_art_*` | P2/P3 | 無降權 `setpriority(-20)` + 存活系統錨點 UID、`Settings↔adbd` 裂腦、PMS 單調性、ART `Modifier.isNative` 與 LSP-A1 `Resources()` 建構子突變檢測 |
| **B9** | `zn_lsp_sepolicy_oracle` | P5 | `AppZygote` 動態 `selinuxfs` 探測 `unshare_lock_file` / `lsposed_file` 及違反 AOSP CTS `neverallow` 之全域越權邊 |
| **B10 / B11** | `zygisk_cfi_shadow` / `lsp_dex2oat_oracle` | P0/P3 | `[anon:cfi shadow]` `mincore()` 零殘影（穿透 ZN 內建連結器自卸載）；`@lsp_dex2oat<stat_hex>` 抽象 Socket 預言機與降級檢查 |

### 域 C / D：VFS 元模組、KernelSU 越獄模式與內核底座（`C1–C6` · `D1–D6`，16 項探針）

| 編號 | 探針 ID | 階段 | 核心不變量與蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **C1–C6** | `ksu_erofs_*` / `vfs_mmap` / `renameat2` / `mount_topo` / `global_residue` | P0–3 | 純 EROFS `statx`/`getdents64`/`O_PATH`、隔離島 `mmap+W_OK`、`renameat2` `-EXDEV`、OEM 只讀 Overlay 白名單、Linux 6.8+ `STATX_MNT_ID_UNIQUE` 後置掛載倒置與全域 `debugfs`/`tmpfs` 殘痕 |
| **D1–D5** | `appzygote_selinux` / `cross_process_diff` / `selinux` / `prop_integrity` / `kernel_anchor` / `abi_oracle` / `apatch_truncate` | P0/3–5 | `J1` DAC 世界可讀 `selinuxfs`、`J2` `AppZygote` 五維 `status` ABI 與靜默策略熱修脫節（`avd.seqno>=4 && policyload==0`）、`J3` `prop_area` 空葉墓碑、`J4` 三行程掛載雜湊閉環、`AT_ENTRY` + 3 段 `[vdso]` + `MIDR_EL1`、哨兵頁 + `execveat` 與 APatch `__NR_truncate` |
| **D6** | `ksu_jailbreak_chronometer` | P0 | **`J6 + J7`（穿透 KSU 3.3.1 `selinux_hide` 與 `soft_restart_fix`）**：raw `newfstatat` 檢測 `/sys/fs/selinux/enforce` VFS `i_mtime` 越獄時間斷層（`J6`），聯合 Bionic `prop_area` 審計 `init.svc.zygote` + `init.svc.surfaceflinger` + `sys.boot_completed` 軟重啟代際寫計數（`J7`） |

---

## 三、用戶端體驗與結構化分析報告

- 預設精簡摺疊卡片，展開無截斷呈現完整 `rawEvidence` 欄位表；支援跟隨系統中英雙語（130 組資源 + 43 項探針）、三檔深淺色 + Material You 動態取色、設定頁手動拉取 [update.json](update.json) 檢查更新，以及 `FileProvider` 一鍵匯出 `.md` 報告。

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
