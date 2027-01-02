# 参考仕様・データソース・謝辞

[简体中文](REFERENCES_AND_SOURCES.md) · [English](REFERENCES_AND_SOURCES.en.md) · [繁體中文](REFERENCES_AND_SOURCES.zh-TW.md) · **日本語**

> **免責事項**：本プロジェクトは **Gemini Neon** によって生成されており、**セキュリティ研究・学習目的のみを意図しています。正式な検知能力を代表するものではありません**。以下に、各プローブ設計・バージョン間互換ルール・OEM ホワイトリスト策定時に参照した公開仕様、OSS プロジェクトおよびコミュニティ資料を明記し、関係各位に謝意を表します。

---

## 1. 公式仕様・カーネルソース・公開データセット

1. **Google Android Key Attestation 公式リポジトリ・テスト仕様**
   - 出典：`android/keyattestation`（`roots.json`・`ConstraintConfig.kt`・`Extension.kt`・公開テストベクタ）
   - 参照内容：2016–2026 Google 公式ハードウェアルート DER SHA-256（2025 `Key Attestation CA1`・2026 `PQC Key Attestation CA1` 含む）、ASN.1 DER 拡張（`OID 1.3.6.1.4.1.11129.2.1.17`）、`Tag 724 MODULE_HASH` 配置規則、Android ≤ 15 `Tag 709` 例外、TEE / StrongBox 世代差（KeyMint 400 vs 300）の正当性根拠。
2. **AOSP フレームワーク・Bionic・Keystore2 / KeyMint・SEPolicy ソース**
   - 出典：`platform/frameworks/base`、`platform/bionic`、`platform/system/security/keystore2`、`platform/system/keymint`、`platform/system/sepolicy`、`platform/system/core/init`
   - 参照内容：`PackageInstallerSession.java`（`MODE_INHERIT_EXISTING` コミット前検証境界）、`atexit.cpp` 24B エントリと `g_pg / 24` 再圧縮閾値、`LinkerBlockAllocator`、`/dev/__properties__/property_info` バイナリ構造と `prop_info::serial` ビット配置、`SECCOMP_ALLOWLIST` 境界、`private/app_zygote.te`、Stable AIDL メタコード（`0x00ffffff` / `0x00fffffe`）。
3. **Linux Kernel 5.10–6.18+（Android GKI 含む）サブシステムソース**
   - 参照内容：`fs/erofs/{inode,dir}.c`（`sizeof(struct erofs_dirent) == 12` 末尾ブロックバイト閉合および Linux 6.0+ `ecce9212d0fd` エントリ単位 `ctx->pos += 12` と 4.19 バックポート／5.4–5.19 ブロック粒度 `ctx->pos` の二重互換を含む）、`kernel/seccomp.c`（`SECCOMP_RET_USER_NOTIF` `wait_for_completion_interruptible` による `nvcsw++`）、`fs/stat.c`（`STATX_ATTR_MOUNT_ROOT = 0x2000`・Linux 6.8+ `STATX_MNT_ID_UNIQUE = 0x4000`）、`fs/f2fs/file.c`、`fs/namei.c`（`do_renameat2` `-EXDEV` 優先序）、`fs/exec.c`、`fs/proc/task_mmu.c`、`fs/notify/{fdinfo,inotify/inotify_user}.c`（`sdev = (major << 20) | minor`・`fhandle-bytes`）、`kernel/cgroup/cgroup.c`、`security/selinux/{selinuxfs,status}.c`、`mm/shmem.c`。

---

## 2. 公開コミュニティ検知器・誤検知排除知見

- **DuckDetector / NativeTest / Momo / Holmes / ApplistDetector などの公開議論**：`DirtySepolicy`（`AppZygote` `selinuxfs`）、`__NR_truncate` ページ挙動、`SettingsProvider` と RO プロパティのクロス照合、マルチサービス可視性整合性。
- **`reveny/Android-Native-Root-Detector` 公開 Issue**：OPLUS ColorOS `/system_ext/*/oplusex/*`・`/product/*` `overlay-overlay`・`/mnt/opex` の正規マウント誤検知事例から 4 条件 RO `overlay` ホワイトリストを抽出。
- **`vvb2060/KeyAttestation`・`eltavine/Duck-Detector-Refactoring` 公開リポジトリ／Issue**：Xiaomi `-74`、中国版 MediaTek 未プロビジョニング RKP StrongBox、MediaTek KeyMint 3.0 `K_attest` テンプレート特性、Samsung Knox / 非 GMS Huawei ルート差、RKP `OID .30`、Google 旧ルート `f92009e853b6b045` 期限切れ免除。
- **Google 公式 Key Attestation 失効リスト（`https://android.googleapis.com/attestation/status`）および API 36 `KeyStoreManager` 仕様**：`assets/attestation_status_snapshot.json`（1,828 件）内蔵および `getSupplementaryAttestationInfo(MODULE_HASH)` 照合。
- **コミュニティ貢献・Issue 提案への謝辞**：[Issue #2](https://github.com/mingzun09/Honeypot-Detector/issues/2) にて Oplus/ColorOS `Settings.Secure.debug_package` の無権限サイドロード記録チャネルを提案・詳細解析してくださった **[@QiuVQ67](https://github.com/QiuVQ67)** 氏（`v2.5.0` `[B16]` に統合）、[Issue #3](https://github.com/mingzun09/Honeypot-Detector/issues/3) にて Binder クエリタイミング・`/data/app` メタデータ・外部ストレージ残骸の 3 チャネルを提案いただいた同氏（非キャッシュ公開 API 化・誤検知対策を経て `v2.6.3` `[B17]` として統合）、ならびに [Issue #5](https://github.com/mingzun09/Honeypot-Detector/issues/5)（着想元：AppVis）にて非 Root クロスサービス可視性チャネルとマルチ OEM 設定台帳を提案いただいた同氏（AOSP ソース・実機 `oplus-framework.jar` 照合と非 Hidden API 回避・誤検知対策を経て `v2.6.5` `[B18]` として統合）に感謝いたします。

---

## 3. 研究対象とした OSS エコシステム一覧

| 技術領域 | 参考研究プロジェクト | 研究焦点 |
| :--- | :--- | :--- |
| **TEE / KeyMint / Keystore2** | [JingMatrix/TEESimulator](https://github.com/JingMatrix/TEESimulator) | `keystore2` `lsplt` Hook、`kmr-ta` 二重モード、`PURPOSE_ATTEST_KEY`、RKP / StrongBox、`ReAttest` |
| **TEE / KeyMint / Keystore2** | [ITxiao6666/CustomMyKeymint](https://github.com/ITxiao6666/CustomMyKeymint)（および上流 `qwq233/OhMyKeymint`） | `/dev/binder` `injector` 合成キャリア、独立 `keymint` デーモン、StrongBox マスク、Soter 偽造、`ta_operation_delay_ms`、`local_rkp` |
| **生体認証ハードウェア鍵プロトコル** | [Tencent/soter](https://github.com/Tencent/soter)（`:soter-core` オフライン統合、BSD-3-Clause：[soter-core/LICENSE](../soter-core/LICENSE)）および [xiaohuangbo/SoterFixer](https://github.com/xiaohuangbo/SoterFixer) | 公式 `SoterCore`（`CertSoterCore`/`BeforeTreble`/`Treble`）、`ISoterService` AIDL プロトコル、RSASSA-PSS ASK/AuthKey/署名エクスポート形式、生体認証ゲート制御、サービス再起動／凍結ダウングレード分析 |
| **リモート `system_server` / PMS** | [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS)（および `aerath-stuff/fgetpriority`） | `system_server` フィルタ境界、`SettingsProvider` / `InstallSourceInfo`、AppData Isolation、`find_user()` 優先度 Hook |
| **カーネル UID・パス隠蔽** | [Rouyashiki/Tosya](https://github.com/Rouyashiki/Tosya) | カーネル空間 `getpriority` / `find_user`・`stat` / `openat` / `getdents64` 隠蔽と `cgroupfs` / ART Profile 境界 |
| **Zygisk / Bionic Linker** | [HSSkyBoy/NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk) | `YukiPLT`、独自リンカ、匿名マッピング、`Atexit::scrubFingerprint()`、中立 `memfd`、`CleanNs` |
| **Zygisk / Bionic Linker** | [Rouyashiki/YukiZygisk](https://github.com/Rouyashiki/YukiZygisk) | カーネル `execve`/`AT_ENTRY`、`YukiLinker`、`YukiPLT`、子プロセス `.text` リマップ |
| **VFS / メタモジュール** | [maxsteeel/nomount](https://github.com/maxsteeel/nomount) | ホスト Superblock 仮想 inode、`statx` 透過、Direct Backing Fast Path、ディレクトリカーソル |
| **VFS / メタモジュール** | [Hybrid-Mount/meta-hybrid_mount](https://github.com/Hybrid-Mount/meta-hybrid_mount) | OverlayFS + Magic Mount + VFS（`hm1` カーソル）3 バックエンド構成と `extra_mount` |
| **VFS / メタモジュール** | [Rouyashiki/Kagami](https://github.com/Rouyashiki/Kagami) & [Rouyashiki/Kasumi](https://github.com/Rouyashiki/Kasumi) | `overlay` / `magic` / `kasumi` (API 19) 3 バックエンド、`kasumi_fop_override` `llseek`/`d_off`、`KASUMI_MAGIC_POS`、合成 `ino`、`SPOOF`/`TARGET`、`inotify` `fdinfo` |
| **VFS / メタモジュール** | [Tools-cx-app/meta-magic_mount-rs](https://github.com/Tools-cx-app/meta-magic_mount-rs) | 単ファイル bind-mount、`tmpfs` スケルトン、シンボリックリンク再構築、`try_umount` |
| **カーネル Root 基盤** | [tiann/KernelSU](https://github.com/tiann/KernelSU) | `sepolicy` 注入、`late-load`、`selinux_hide`（`backup_sepolicy` / `fake_status`）、`soft_reboot.rs`、`try_umount`、`resetprop`、`app_zygote` |
| **カーネル Root 基盤** | [SukiSU-Nova/SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) | `mount_hide`、`selinux_hide`、`fake_status`、`cpu_spoof`、`version_spoof`、LKM 機能フラグ |
| **カーネル Root 基盤** | [bmax121/APatch](https://github.com/bmax121/APatch) | KernelPatch `__NR_truncate (45)` SuperCall、Linux 6.7 前後の `nofault` 境界、既定 `exclude=0` |

---

## 4. プライバシーおよびリポジトリ清浄性に関する声明

- `.gitignore` によりローカル署名鍵（`keystore/`・`keystore.properties`・`*.jks`）、ローカル SDK パス、ビルドキャッシュ、実機ハードウェア要約・スクリーンショットを含むテストデータ（`data/`）を厳格に除外しています。
- ドキュメントは抽象的な機構と汎用的な不変量のみを扱い、個人端末の秘密鍵・実 Keybox・機密識別子は一切公開しません。
