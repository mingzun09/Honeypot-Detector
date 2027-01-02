# 資料借鏡、規範依據與參考來源說明

[简体中文](REFERENCES_AND_SOURCES.md) · [English](REFERENCES_AND_SOURCES.en.md) · **繁體中文** · [日本語](REFERENCES_AND_SOURCES.ja.md)

> **聲明**：本專案由 **Gemini Neon** 生成，**僅供安全研究與學習參考，不代表任何正式檢測能力**。以下列出本專案在設計各檢測探針、跨版本相容規則及廠商過濾白名單時所借鏡的公開規範、開源專案與社群研究資料，謹向相關開源作者與維護者致謝。

---

## 一、官方標準規範、內核原始碼與公開資料集

1. **Google Android Key Attestation 官方倉庫與測試規範**
   - 來源：`android/keyattestation`（`roots.json`、`ConstraintConfig.kt`、`Extension.kt` 及公開多機型測試規範）
   - 借鏡內容：內建 2016–2026 Google 官方硬體認證根證書 DER SHA-256 指紋（含 2025 `Key Attestation CA1` 與 2026 `PQC Key Attestation CA1`）、ASN.1 DER 擴展（`OID 1.3.6.1.4.1.11129.2.1.17`）、`Tag 724 MODULE_HASH` 規則、Android ≤ 15 `Tag 709` 豁免及 TEE 與 StrongBox 跨代版本號合法性。
2. **AOSP 系統框架、Bionic 與 Keystore2 / KeyMint 參考原始碼**
   - 來源：`platform/frameworks/base`、`platform/bionic`、`platform/system/security/keystore2`、`platform/system/keymint`、`platform/system/sepolicy`、`platform/system/core/init`
   - 借鏡內容：`PackageInstallerSession.java`（`MODE_INHERIT_EXISTING` 提交前校驗邊界）、`atexit.cpp` 24B 條目佈局與 `g_pg / 24` 重壓實閾值、`LinkerBlockAllocator`、`/dev/__properties__/property_info` 二進位結構與 `prop_info::serial` 位域、`SECCOMP_ALLOWLIST` 邊界、`private/app_zygote.te` 與 Stable AIDL 元事務編碼（`0x00ffffff` / `0x00fffffe`）。
3. **Linux Kernel 5.10–6.18+（含 Android GKI）子系統原始碼**
   - 借鏡內容：`fs/erofs/{inode,dir}.c`（含 `sizeof(struct erofs_dirent) == 12` 尾塊位元組閉合，以及 Linux 6.0+ `ecce9212d0fd` 逐項 `ctx->pos += 12` 與舊版 4.19 回移／5.4–5.19 塊粒度 `ctx->pos` 雙語意相容）、`kernel/seccomp.c`（`SECCOMP_RET_USER_NOTIF` `wait_for_completion_interruptible` 觸發 `nvcsw++`）、`fs/stat.c`（`STATX_ATTR_MOUNT_ROOT = 0x2000` 與 Linux 6.8+ `STATX_MNT_ID_UNIQUE = 0x4000`）、`fs/f2fs/file.c`、`fs/namei.c`（`do_renameat2` `-EXDEV` 先於 `-EROFS`）、`fs/exec.c`、`fs/proc/task_mmu.c`、`fs/notify/{fdinfo,inotify/inotify_user}.c`（`sdev = (major << 20) | minor` 與 `fhandle-bytes`）、`kernel/cgroup/cgroup.c`、`security/selinux/{selinuxfs,status}.c` 與 `mm/shmem.c`。

---

## 二、公開安全社群檢測器與誤報排除思路借鏡

- **DuckDetector / NativeTest / Momo / Holmes / ApplistDetector 等社群公開討論**：借鏡 `DirtySepolicy`（`AppZygote` `selinuxfs`）、`__NR_truncate` 頁行為、`SettingsProvider` 跨通道一致與多系統服務套件可見性交叉校驗。
- **`reveny/Android-Native-Root-Detector` 公開 Issue**：借鏡 OPLUS ColorOS `/system_ext/*/oplusex/*`、`/product/*` `overlay-overlay` 與 `/mnt/opex` 合法掛載案例，提煉出四條件只讀 `overlay` 結構白名單。
- **`vvb2060/KeyAttestation` 與 `eltavine/Duck-Detector-Refactoring` 公開倉庫與 Issue**：借鏡小米 `-74`、國行天璣未預置 RKP StrongBox、聯發科 KeyMint 3.0 `K_attest` 模板特異行為、三星 Knox / 華為無 GMS 根差異、RKP `OID .30` 與 Google 舊根 `f92009e853b6b045` 過期豁免。
- **Google 官方 Key Attestation 吊銷清單（`https://android.googleapis.com/attestation/status`）與 API 36 `KeyStoreManager` 規範**：內建 `assets/attestation_status_snapshot.json`（1,828 筆）與 `getSupplementaryAttestationInfo(MODULE_HASH)` 校驗。
- **社群貢獻與 Issue 提案致謝**：感謝 **[@QiuVQ67](https://github.com/QiuVQ67)** 於 [Issue #2](https://github.com/mingzun09/Honeypot-Detector/issues/2) 提出並詳盡分析 Oplus/ColorOS `Settings.Secure.debug_package` 零權限側載套件記錄通道（已於 `v2.5.0` 整合至 `[B16]`），於 [Issue #3](https://github.com/mingzun09/Honeypot-Detector/issues/3) 提出 Binder 查詢時序、`/data/app` 元資料與外部儲存殘留三類檢測思路（經無快取 API 優化與防誤報校準後已於 `v2.6.3` 整合為 `[B17]` 探針），並於 [Issue #5](https://github.com/mingzun09/Honeypot-Detector/issues/5)（靈感來源：AppVis）分享非 Root 跨服務可見性側通道與多廠商設定帳本提案（經 AOSP 原始碼與實機 `oplus-framework.jar` 核驗、零 Hidden API 繞過與防誤報優化後已於 `v2.6.5` 整合為 `[B18]` 探針）。

---

## 三、研究與分析的開源生態專案清單

| 技術域 | 參考研究專案 | 研究聚焦點 |
| :--- | :--- | :--- |
| **TEE / KeyMint / Keystore2** | [JingMatrix/TEESimulator](https://github.com/JingMatrix/TEESimulator) | `keystore2` `lsplt` Hook、`kmr-ta` 雙模式、`PURPOSE_ATTEST_KEY`、RKP / StrongBox 與 `ReAttest` |
| **TEE / KeyMint / Keystore2** | [ITxiao6666/CustomMyKeymint](https://github.com/ITxiao6666/CustomMyKeymint)（及上游 `qwq233/OhMyKeymint`） | `/dev/binder` `injector` 合成載體、獨立 `keymint` 行程、StrongBox 遮罩、Soter 偽造、`ta_operation_delay_ms` 與 `local_rkp` |
| **生物認證硬體金鑰協議** | [Tencent/soter](https://github.com/Tencent/soter)（含離線整合 `:soter-core`，BSD-3-Clause，詳見 [soter-core/LICENSE](../soter-core/LICENSE)）及 [xiaohuangbo/SoterFixer](https://github.com/xiaohuangbo/SoterFixer) | 官方 `SoterCore`（`CertSoterCore`/`BeforeTreble`/`Treble`）、`ISoterService` AIDL 協議、RSASSA-PSS ASK/AuthKey/簽章匯出格式、硬體生物認證門控與服務重啟／凍結降級邊界分析 |
| **遠端 `system_server` / PMS** | [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS)（及 `aerath-stuff/fgetpriority`） | `system_server` 過濾邊界、`SettingsProvider` / `InstallSourceInfo`、AppData Isolation 與 `find_user()` 攔截 |
| **內核 UID / 路徑隱藏** | [Rouyashiki/Tosya](https://github.com/Rouyashiki/Tosya) | 內核態 `getpriority` / `find_user`、`stat` / `openat` / `getdents64` 隱藏與 `cgroupfs` / ART Profile 跨平面邊界 |
| **Zygisk / Bionic Linker** | [HSSkyBoy/NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk) | `YukiPLT`、自訂 Linker、匿名映射、`Atexit::scrubFingerprint()`、中性 `memfd` 與 `CleanNs` |
| **Zygisk / Bionic Linker** | [Rouyashiki/YukiZygisk](https://github.com/Rouyashiki/YukiZygisk) | 內核級 `execve`/`AT_ENTRY` 入口、`YukiLinker`、`YukiPLT` 與子行程 `.text` 重映射 |
| **VFS / 元模組** | [maxsteeel/nomount](https://github.com/maxsteeel/nomount) | 宿主 Superblock 虛擬 inode、`statx` 透傳、Direct Backing Fast Path 與目錄游標 |
| **VFS / 元模組** | [Hybrid-Mount/meta-hybrid_mount](https://github.com/Hybrid-Mount/meta-hybrid_mount) | OverlayFS + Magic Mount + VFS（`hm1` 游標）三後端混合路由與 `extra_mount` |
| **VFS / 元模組** | [Rouyashiki/Kagami](https://github.com/Rouyashiki/Kagami) & [Rouyashiki/Kasumi](https://github.com/Rouyashiki/Kasumi) | `overlay` / `magic` / `kasumi` (API 19) 三後端、`kasumi_fop_override` `llseek`/`d_off`、`KASUMI_MAGIC_POS`、合成 `ino`、`SPOOF`/`TARGET` 與 `inotify` `fdinfo` |
| **VFS / 元模組** | [Tools-cx-app/meta-magic_mount-rs](https://github.com/Tools-cx-app/meta-magic_mount-rs) | 單檔 bind-mount、`tmpfs` 骨架目錄、重建符號連結與 `try_umount` |
| **內核 Root 底座** | [tiann/KernelSU](https://github.com/tiann/KernelSU) | `sepolicy` 注入、`late-load`、`selinux_hide`（`backup_sepolicy` / `fake_status`）、`soft_reboot.rs`、`try_umount`、`resetprop` 與 `app_zygote` |
| **內核 Root 底座** | [SukiSU-Nova/SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) | `mount_hide`、`selinux_hide`、`fake_status`、`cpu_spoof`、`version_spoof` 與 LKM 特性 |
| **內核 Root 底座** | [bmax121/APatch](https://github.com/bmax121/APatch) | KernelPatch `__NR_truncate (45)` SuperCall、Linux 6.7 前後 `nofault` 分界與預設 `exclude=0` |

---

## 四、資料隱私與倉庫潔淨聲明

- 本倉庫已透過 `.gitignore` 嚴格排除本地簽章金鑰（`keystore/`、`keystore.properties`、`*.jks`）、本地 SDK 路徑、建置快取及任何含真實裝置硬體摘要／截圖之測試資料（`data/`）。
- 文件內容僅聚焦抽象機制與通用架構不變量，絕不發佈個人裝置私鑰、真實 Keybox 或敏感憑證。
