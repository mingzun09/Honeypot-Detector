<div align="center">

# 🍯 Honeypot Detector (`v2.4.7`)

**Android 13–18 非 Root サンドボックス向け 決定論的ハニーポットプローブ・システム整合性研究フレームワーク**

[简体中文](README.md) · [English](README.en.md) · [繁體中文](README.zh-TW.md) · **日本語**

[![Android](https://img.shields.io/badge/Android-13%E2%80%9318%20(API%2033%E2%80%9338)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Architecture](https://img.shields.io/badge/Arch-ARM64--v8a-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Sandbox](https://img.shields.io/badge/Sandbox-Non--Root%20%C2%B7%20Seccomp%3D2-0B57D0?style=flat-square)](#1-アーキテクチャとゼロ汚染-6-フェーズパイプライン)
[![UI](https://img.shields.io/badge/UI-Material%203%20Expressive%20%C2%B7%20EN%2FZH%20%C2%B7%20DayNight-D97706?style=flat-square)](#3-クライアント体験と構造化-markdown-レポート)
[![Probes](https://img.shields.io/badge/Probes-52%20Honeypot%20Invariants-126B56?style=flat-square)](#2-4-大技術領域と-52-プローブ一覧)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)
[![Attribution](https://img.shields.io/badge/Generated%20by-Gemini%20Neon%20(Research%20Only)-8B5CF6?style=flat-square)](#免責事項クレジット)

</div>

---

## 免責事項・クレジット

> **本プロジェクトのソースコード、アーキテクチャ設計およびドキュメントはすべて Gemini Neon によって生成されたものであり、Android セキュリティ機構・システム整合性検証原理・マルチベンダー互換性の研究および学習目的のみを意図しています。正式・商用・本番環境向けの検知能力を代表するものではなく、いかなる端末や実行環境の安全性も保証しません。** 本番リスク制御・コンプライアンス認証・法令や規約に反する用途での利用は行わないでください。

---

## 主な特徴

- **ゼロ特権サンドボックス境界**：通常の `u:r:untrusted_app_*` サンドボックス（`Seccomp=2`、非 Root、特殊権限なし）内で完全に動作します。全 52 項目の検知プローブは完全オフラインで実行され、`INTERNET` 権限は設定画面で手動更新確認（HTTPS＋GitHub ドメイン許可リスト＋64KB 上限）を行う際のみ使用します。Android 12+ `dataExtractionRules` による D2D 移行防止を含み、Android 13–18（Android 17 QPR3 の `ADB_ENABLED` 秘匿仕様対応）・4KB/16KB・ARMv8–v9（PAC/TBI/MTE/BTI）に対応。
- **52 種類の中立表記ハニーポット不変量**：脆弱なブラックリストや高ノイズ計測を排し、**ハードウェア証明・鍵プロトコル（`A10` 特徴閉ループ＋ラップ鍵差分、`A11` 公式 `Tencent/soter` `:soter-core` 統合生体鍵プロトコル `S1–S11`＋`C3`/`C5`/`D2` 連携反隠蔽）**・**ランタイム／プロセスメモリ／システムサービス（`B6` `SECCOMP_RET_USER_NOTIF` コンテキスト切替ロックステップ・`B14` 1.5s 上限・`B15` 初期 `task_io_accounting`）**・**マウントトポロジと VFS（`C3 V1` EROFS バイト会計・EROFS/EXT4 `st_nlink`＋`getdents64→statx(-ENOENT)`）**・**カーネル基盤と SELinux** の 4 領域を網羅し、全 52 プローブ名称を特定モジュール名に依存しない中立的な異常記述に統一して完全な `rawEvidence` JSON を出力します。
- **オフライン証明書チェーン・Keystore2・生体鍵プロトコル検証**：2016–2026 Google 公式ハードウェアルートおよびプロセスキャッシュ済み **1,822 件 Google 公式 CRL**、堅牢化 CBOR デコード、API 36+ `KeyStoreManager MODULE_HASH` DER `Modules` ↔ `/apex/apex-info-list.xml` 閉ループ、6 状態 **`NATIVE_GREEN` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)`** 判定、直結 **`A9+`**・**`A10`**、さらに公式 `:soter-core`＋純 BigInteger RSASSA-PSS による **`A11`** 生体認証ハードウェア鍵プロトコル・TA 生存・連携反隠蔽監査を搭載。
- **Material 3 Expressive クライアント**：`HoneypotViewModel + StateFlow` による並列高速化と画面回転耐性、ハニーポット型アダプティブアイコン、折り畳みカード展開による全生データ表示、EN/ZH バイリンガル UI（52 中立プローブ＋Android 13+ アプリ個別言語設定）、3 段階テーマ＋ダイナミックカラー、手動 `update.json` 確認（フル SHA-256 コピー対応）、非同期 `.md` レポート出力に対応。

---

## 1. アーキテクチャとゼロ汚染 6 フェーズパイプライン

プローブ間でのページテーブル・`smaps` CoW・Bionic Linker ヒープ・`atexit`・KeyMint スロットの相互汚染を防ぐため、`v2.4.7` は **6 段階「集約スナップショット＋分離プローブ」パイプライン（Phase 0 → Phase 5）** を採用し、Phase 0–1 完了後に独立エンジンを並列ファンアウト実行します：

- **Phase 0（集約・読み取り専用スナップショット）**：ARM64 raw `svc #0` で `smaps`/`maps`/`auxv`/`mountinfo`/`fd`/`dl_iterate_phdr`/`property_info` を凍結し、`B1`・`B3`・`B4`・`B10`・`B12`・`C6+`（Zygote ゼロダーティ VMA↔ディスク `pread64`）・`D3+`・`D6 (J6/J7)` を実行後、Phase 0b で 32MB コア `.text` 照合と全 GOT/`GLOB_DAT` 監査（`B5+`）を実施。
- **Phase 1（集約・有界 RO VFS 走査）**：単一の `getdents64` + `statx(ALL|MNT_ID|MNT_ID_UNIQUE)` + ホットスポットファイル／ディレクトリ + `statfs` + `O_PATH fdinfo/statfs` で `C1+`・`C3+`（`V1` EROFS バイト会計＋`statx(-ENOENT)`）・`C5`・`C7`・`C8` を評価。
- **Phase 2（集約・KeyMint マトリクス & ART/PMS 監査）**：`A1`・`A2`・`A3`・`A7`・`A8+`・`B7`・`B8+`・`B8A` を評価。
- **Phase 3（分離・低〜中副作用プローブ）**：`A4`・`B11`・`C2`（ゼロ `malloc`）・`C4`・`C9`（`inotify fdinfo`）・`B6`（`SECCOMP_RET_USER_NOTIF` ロックステップ含む）・`D2S`。
- **Phase 4（分離・高副作用強隔離）**：KeyMint は `A6 → A5 → A9+ → A10` の直列実行、`D4`・`D1A`・`D5`（ゼロ `malloc`）・`B14`（ABBA ステップ＋1.5s 上限）は独立使い捨て `fork()` 子プロセスで実行。
- **Phase 5（分離・クロスプロセス対照・非メインスレッド IPC）**：`A11` 生体認証ハードウェア鍵プロトコル（公式 `:soter-core`＋`S1–S11`＋`C3/C5/D2` 連携反隠蔽）、UI レス短命プロセス `:probe_b2`（`B2`）、等長 46B 初期 `task_io_accounting`（`B15`）および `AppZygote` + `IsolatedProcess`（`B9`・`B13`・`D1`・`D2+` `/system_ext/app` 含む）。

---

## 2. 4 大技術領域と 52 プローブ一覧

> 各プローブの詳細な原理・カーネルソース根拠・フォールバック境界は [docs/ARCHITECTURE_AND_PROBES.ja.md](docs/ARCHITECTURE_AND_PROBES.ja.md) を参照してください。

### 領域 A：TEE / KeyMint / Keystore2 証明書チェーン・生体ハードウェア鍵プロトコル（`A1–A11`、14 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **A1** | `att_attest_key_split` | P2 | `PURPOSE_ATTEST_KEY` 同一 TEE 二重エンジン整合性、混合用途・クロスレベル拒否検証（MediaTek KeyMint 3.0 テンプレート対応） |
| **A2** | `att_chain_root` / `att_multikey_matrix` | P2 | Google 2016–2026 公式ルート、`AKI↔SKI`、Factory EC→RSA 検証、4 次元 StrongBox 宣言照合＋非証明 StrongBox 生存確認 |
| **A3** | `att_der_structure` / `att_device_props_gpu` | P2 | 正規 ASN.1 DER タグ昇順、`Tag 709/724`、`Tag 710–717` サイレント剥離検出、ヘッドレス Vulkan 物理 GPU `vendorID` 照合 |
| **A4** | `att_binder_aidl` | P3 | `libbinder_ndk` 直結 `IKeystoreService/default` および TEE/StrongBox Stable AIDL バージョン／ハッシュ同源・シングルトン監査 |
| **A5 / A6** | `att_strongbox_limits` / `att_keymint_bounds` | P4 | StrongBox 禁止アルゴリズム・並列スロット LRU；`0/128/129/512/4096B` 境界、`setMaxUsageCount(1)`、`OAEP`/`X25519`/`Ed25519`/`ORIGIN_IMPORTED` |
| **A7** | `att_rot_vbmeta` / `att_sentinel_immutability` | P2 | `RootOfTrust` 双方向照合、同パーティション SPL、ROM ビルド日時因果律（`ro.build.date.utc` vs 証明書 SPL）、OMK 空白プロパティ痕跡、永続センチネル鍵 |
| **A8 / A9** | `att_rkp_crl_egreen` / `att_binder_lifecycle` | P2/P4 | **`A8+`** RKP CBOR・キャッシュ済 1,822 件 CRL・API 36+ DER `Modules` ↔ APEX 閉ループ・6 状態判定；**`A9+`** 合成ハンドル・異源例外・`TAG_EARLY_BOOT_ONLY` `createOperation(-73)`・無 TA Binder RTT 正規化 |
| **A10 / A11** | `att_char_wrap_diff` / `biometric_key_protocol` | P4/P5 | **`A10`** ネイティブ `getKeyEntry()` 証明書↔TEE 特徴閉ループ（`H1`/`H1b`）＋CTS `SecureKeyWrapper` 差分（`H3a`）＋`maxUsage=1` 差分（`H4a`）；**強化 `A11`** 公式 `Tencent/soter`（`:soter-core`：`CertSoterCore`/`BeforeTreble`/`Treble` `S9`）＋純 BigInteger RSASSA-PSS 検証（`S1–S11`：Trustonic Kinibi ゼロ番兵免除・TA 生存 `S8`・HAL 再起動監視 `S10`・凍結/ディスク APK 検査 `S11` および **`C3`/`C5`/`D2` 連携による経路隠蔽＋PMS 隠蔽偽装の貫通**） |

### 領域 B：ランタイム・プロセスメモリ・システムサービス（`B1–B15`、19 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **B1–B5** | `zygisk_smaps` / `linker_lifo` / `atexit` / `anon_elf` / `elf_*` | P0/P5 | コア ELF ゼロダーティ＋ZN-4、`:probe_b2` LIFO、`atexit` 安全読取＋再圧縮代数、VMA↔Linker 閉ループ＋ZN-3/5＋LSP-A2、**`B5+` 32MB `.text`＋256 庫 GOT/`GLOB_DAT`＋`dladdr` 入口照合** |
| **B6–B8A** | `user_prio_consistency` / `debug_settings_install_src` / `multiservice_pkg_matrix` | P2/P3 | 非降格 `setpriority(-20)`＋**新規 `SECCOMP_RET_USER_NOTIF` `voluntary_ctxt_switches` 1:1 ロックステップ（`32/32` vs `0/0`）**＋アンカー UID、`Settings↔adbd`＋`InstallSource`、`B8+` クロスサービス可視性、`B8A` OEM `PackageManager` 親クラス走査＋LSP-A1 `Resources()` 変異 |
| **B9–B15** | `sepolicy_neverallow_audit` / `cfi_shadow_integrity` / `dex2oat_socket_audit` / `sigaction_ownership` / `isolated_profile_cgroup` / `prio_threshold_step` / `early_io_accounting` | P0/3–5 | `AppZygote` ポリシーと CTS `neverallow`、`CFI Shadow` ゼロ残影、`@lsp_dex2oat`、`B12` シグナルハンドラ帰属、`B13` `cgroup.events populated=1`、`B14` ゼロ `malloc` 4 対 ABBA 閾値ステップ（**64 回事前校正＋1.5s 上限追加**）、および **`B15` 初期 `task_io_accounting` 3 層監査** |

### 領域 C / D：VFS メタモジュール・Kasumi API 19・KernelSU 脱獄モード・カーネル基盤（`C1–C9`・`D1–D6`、19 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **C1–C9** | `vfs_ro_metadata` / `vfs_ro_dirent` / `vfs_ro_mmap_w_ok` / `vfs_rename_boundary` / `vfs_mount_topology` / `vfs_global_residue` / `vfs_fdinfo_consistency` / `vfs_dir_lseek` / `vfs_inotify_fdinfo` | P0–3 | **`C1+/C3+`** 13 ホットスポット＋合成 `0xC0000000` inode 物理上界＋仮想ディレクトリ xattr＋**新規 `C3 V1` EROFS バイト会計（`I1/I2/I3`）および `getdents64→statx(-ENOENT)` 分裂**、**`C6+`** Zygote ゼロダーティ先頭 4KB↔ディスク `pread64`、**`C7`** `O_PATH fdinfo+statfs`、**`C8`** ディレクトリ `lseek(SEEK_END/12)`＋線形 `d_off`、および **`C9`** `inotify fdinfo` 露出・`fhandle-bytes` 欠落 |
| **D1–D5** | `appzygote_selinux` / `cross_process_diff` / `selinux` / `prop_integrity` / `kernel_anchor` / `abi_oracle` / `apatch_truncate` | P0/3–5 | `J1` DAC `selinuxfs`、`J2` `AppZygote` 5 次元 `status` ABI、**`D3+`** 全量 150+ `prop_area` 空リーフ墓標＋物理オフセット単調性、**`D2+` 3 プロセスマウント＋7 RO ディレクトリ / 10 ホットスポット（`/system_ext/app`・`/product/app`・両パーティション `SoterService.apk` 含む）ハッシュ閉ループ**、`AT_ENTRY`＋`[vdso]`＋`MIDR_EL1`、ガードページ＋`execveat`・ゼロ `malloc` `__NR_truncate` |
| **D6** | `ksu_jailbreak_chronometer` | P0 | **`J6 + J7`（KSU v3.3.1 `selinux_hide` と `soft_restart_fix` を貫通）**：raw `newfstatat` による `/sys/fs/selinux/enforce` VFS `i_mtime` 後発改変断層（`J6` Tier 1）と、Bionic `prop_area` `init.svc.zygote`/`surfaceflinger`/`boot_completed` ソフトリブート世代シリアル監査（単独 `J7` Tier 2） |

---

## 3. クライアント体験と構造化 Markdown レポート

- `HoneypotViewModel + StateFlow` による状態保持、全カード初期折り畳み・展開時ゼロ省略の全フィールド表示、EN/ZH バイリンガル（52 中立プローブ＋Android 13+ アプリ個別言語設定）、3 段階テーマ＋ダイナミックカラー、HTTPS ホワイトリスト手動 [update.json](update.json) 確認、非同期 `.md` レポート出力を備えています。

---

## 4. ビルド方法（Windows PowerShell）

```powershell
# Debug APK
.\gradlew.bat :app:assembleDebug

# Release APK（先に keystore.properties.example を keystore.properties にコピーして設定）
.\gradlew.bat :app:assembleRelease
```

---

## 5. 参考文献・出典

仕様書・カーネルソース・コミュニティ基準の詳細は [docs/REFERENCES_AND_SOURCES.ja.md](docs/REFERENCES_AND_SOURCES.ja.md) を参照してください。
