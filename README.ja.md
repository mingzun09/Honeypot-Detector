<div align="center">

# 🍯 Honeypot Detector (`v2.3.1`)

**Android 13–18 非 Root サンドボックス向け 決定論的ハニーポットプローブ・システム整合性研究フレームワーク**

[简体中文](README.md) · [English](README.en.md) · [繁體中文](README.zh-TW.md) · **日本語**

[![Android](https://img.shields.io/badge/Android-13%E2%80%9318%20(API%2033%E2%80%9338)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Architecture](https://img.shields.io/badge/Arch-ARM64--v8a-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Sandbox](https://img.shields.io/badge/Sandbox-Non--Root%20%C2%B7%20Seccomp%3D2-0B57D0?style=flat-square)](#1-アーキテクチャとゼロ汚染-6-フェーズパイプライン)
[![UI](https://img.shields.io/badge/UI-Material%203%20Expressive%20%C2%B7%20EN%2FZH%20%C2%B7%20DayNight-D97706?style=flat-square)](#3-クライアント体験と構造化-markdown-レポート)
[![Probes](https://img.shields.io/badge/Probes-49%20Honeypot%20Invariants-126B56?style=flat-square)](#2-4-大技術領域と-49-プローブ一覧)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)
[![Attribution](https://img.shields.io/badge/Generated%20by-Gemini%20Neon%20(Research%20Only)-8B5CF6?style=flat-square)](#免責事項クレジット)

</div>

---

## 免責事項・クレジット

> **本プロジェクトのソースコード、アーキテクチャ設計およびドキュメントはすべて Gemini Neon によって生成されたものであり、Android セキュリティ機構・システム整合性検証原理・マルチベンダー互換性の研究および学習目的のみを意図しています。正式・商用・本番環境向けの検知能力を代表するものではなく、いかなる端末や実行環境の安全性も保証しません。** 本番リスク制御・コンプライアンス認証・法令や規約に反する用途での利用は行わないでください。

---

## 主な特徴

- **ゼロ特権サンドボックス境界**：通常の `u:r:untrusted_app_*` サンドボックス（`Seccomp=2`、非 Root、特殊権限なし）内で完全に動作します。全 49 項目の検知プローブは完全オフラインで実行され、`INTERNET` 権限は設定画面で手動更新確認（HTTPS＋GitHub ドメイン許可リスト＋64KB 上限）を行う際のみ使用します。Android 12+ `dataExtractionRules` による D2D 移行防止を含み、Android 13–18・4KB/16KB・ARMv8–v9（PAC/TBI/MTE/BTI）に対応。
- **49 種類のハニーポット不変量**：脆弱なブラックリストや高ノイズ計測を排し、**TEE / KeyMint / RKP / CRL / OMK**、**Zygisk Next 1.5.x / LSPosed v2.2.x / Bionic / シグナルハンドラ (`B12`) / HMA-OSS / Tosya (`B13`/`B14`)**、**VFS / EROFS / `O_PATH` fdinfo (`C7`) / Kasumi API 19 (`C8`/`C9`) / メタモジュール**、**KernelSU 脱獄モード（`late-load` / `selinux_hide` / `soft_reboot` / 全量 `prop_area`）** の 4 領域を網羅し、全プローブで完全な `rawEvidence` JSON を出力します。
- **オフライン証明書チェーン検証 & Keystore2 Binder オラクル**：2016–2026 Google 公式ハードウェアルートおよびプロセスキャッシュ済み **1,822 件 Google 公式 CRL**、堅牢化 CBOR デコード、API 36+ `KeyStoreManager MODULE_HASH` DER `Modules` ↔ `/apex/apex-info-list.xml` 閉ループ、6 状態 **`NATIVE_GREEN` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)`** 判定、さらに **`A9+`** 合成ハンドル・`TAG_EARLY_BOOT_ONLY` `createOperation(-73)`・RTT 正規化遅延オラクルを搭載。
- **Material 3 Expressive クライアント**：`HoneypotViewModel + StateFlow` による並列高速化と画面回転耐性、ハニーポット型アダプティブアイコン、折り畳みカード展開による全生データ表示、EN/ZH バイリンガル UI（49 プローブ＋Android 13+ アプリ個別言語設定）、3 段階テーマ＋ダイナミックカラー、手動 `update.json` 確認（フル SHA-256 コピー対応）、非同期 `.md` レポート出力に対応。

---

## 1. アーキテクチャとゼロ汚染 6 フェーズパイプライン

プローブ間でのページテーブル・`smaps` CoW・Bionic Linker ヒープ・`atexit`・KeyMint スロットの相互汚染を防ぐため、`v2.3.1` は **6 段階「集約スナップショット＋分離プローブ」パイプライン（Phase 0 → Phase 5）** を採用し、Phase 0–1 完了後に 5 系統の独立エンジンを並列ファンアウト実行します：

- **Phase 0（集約・読み取り専用スナップショット）**：ARM64 raw `svc #0` で `smaps`/`maps`/`auxv`/`mountinfo`/`fd`/`dl_iterate_phdr`/`property_info` を凍結し、`B1`・`B3`・`B4`・`B10`・`B12`・`C6+`（Zygote ゼロダーティ VMA↔ディスク `pread64`）・`D3+`・`D6 (J6/J7)` を実行後、Phase 0b で 32MB コア `.text` 照合と全 GOT/`GLOB_DAT` 監査（`B5+`）を実施。
- **Phase 1（集約・有界 RO VFS 走査）**：単一の `getdents64` + `statx(ALL|MNT_ID|MNT_ID_UNIQUE)` + 13 ホットスポット + `statfs` + `O_PATH fdinfo/statfs` で `C1+`・`C3+`・`C5`・`C7`・`C8`（Kasumi `SPOOF` 貫通 `lseek`/`d_off`）を評価。
- **Phase 2（集約・KeyMint マトリクス & ART/PMS 監査）**：`A1`・`A2`・`A3`・`A7`・`A8+`・`B7`・`B8+`・`B8A` を評価。
- **Phase 3（分離・低〜中副作用プローブ）**：`A4`・`B11`・`C2`（ゼロ `malloc`）・`C4`・`C9`（Kasumi `inotify fdinfo`）・`B6`・`D2S`。
- **Phase 4（分離・高副作用強隔離）**：KeyMint は `A6 → A5 → A9+` の直列実行、`D4`・`D1A`・`D5`（ゼロ `malloc`）・`B14`（Tosya `TSY-H1` ABBA ステップ）は独立した使い捨て `fork()` 子プロセスで実行。
- **Phase 5（分離・クロスプロセス対照・非メインスレッド IPC）**：UI レス短命プロセス `:probe_b2`（`B2`）および `AppZygote (u:r:app_zygote)` + `IsolatedProcess`（`B9`・`B13` Tosya `cgroup.events populated=1` 二重オラクル・`D1`・`D2+` 3 プロセス RO ハッシュ閉ループ）。

---

## 2. 4 大技術領域と 49 プローブ一覧

> 各プローブの詳細な原理・カーネルソース根拠・フォールバック境界は [docs/ARCHITECTURE_AND_PROBES.ja.md](docs/ARCHITECTURE_AND_PROBES.ja.md) を参照してください。

### 領域 A：TEE / KeyMint / Keystore2 証明書チェーン（`A1–A9`、12 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **A1** | `att_attest_key_split` | P2 | `PURPOSE_ATTEST_KEY` 同一 TEE 二重エンジン整合性、混合用途・クロスレベル拒否検証（MediaTek KeyMint 3.0 テンプレート対応） |
| **A2** | `att_chain_root` / `att_multikey_matrix` | P2 | Google 2016–2026 公式ルート、`AKI↔SKI`、Factory EC→RSA 検証、4 次元 StrongBox 宣言照合＋非証明 StrongBox 生存確認 |
| **A3** | `att_der_structure` / `att_device_props_gpu` | P2 | 正規 ASN.1 DER タグ昇順、`Tag 709/724`、`Tag 710–717` サイレント剥離検出、ヘッドレス Vulkan 物理 GPU `vendorID` 照合 |
| **A4** | `att_binder_aidl` | P3 | `libbinder_ndk` 直結 `IKeystoreService/default` および TEE/StrongBox Stable AIDL バージョン／ハッシュ同源・シングルトン監査 |
| **A5 / A6** | `att_strongbox_limits` / `att_keymint_bounds` | P4 | StrongBox 禁止アルゴリズム・並列スロット LRU；`0/128/129/512/4096B` 境界、`setMaxUsageCount(1)`、`OAEP`/`X25519`/`Ed25519`/`ORIGIN_IMPORTED` |
| **A7** | `att_rot_vbmeta` / `att_sentinel_immutability` | P2 | `RootOfTrust` 双方向照合、同パーティション SPL、ROM ビルド日時因果律（`ro.build.date.utc` vs 証明書 SPL）、OMK 空白プロパティ痕跡、永続センチネル鍵 |
| **A8 / A9** | `att_rkp_crl_egreen` / `att_omk_binder_oracle` | P2/P4 | **`A8+`** RKP CBOR・キャッシュ済 1,822 件 CRL・API 36+ DER `Modules` ↔ APEX 閉ループ・6 状態判定；**`A9+`** `OMK-1/2/4/5`・`TAG_EARLY_BOOT_ONLY` `createOperation(-73)`・無 TA Binder RTT 正規化 |

### 領域 B：Zygisk Next / LSPosed / Bionic / ART / HMA-OSS / Tosya（`B1–B14`、18 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **B1–B5** | `zygisk_smaps` / `linker_lifo` / `atexit` / `anon_elf` / `elf_*` | P0/P5 | コア ELF ゼロダーティ＋ZN-4、`:probe_b2` LIFO、`atexit` 安全読取＋再圧縮代数、VMA↔Linker 閉ループ＋ZN-3/5＋LSP-A2、**`B5+` 32MB `.text`＋256 庫 GOT/`GLOB_DAT`＋`dladdr` 入口照合** |
| **B6–B8A** | `ksu_priority_inline` / `hma_*` / `zygisk_art_*` | P2/P3 | 非降格 `setpriority(-20)`＋アンカー UID 覚醒、`nativeGetSystemProperty` `Settings↔adbd`＋`PACKAGE_SOURCE_STORE=2`、**`B8+`** クロスサービス可視性、**`B8A`** OEM `PackageManager` 親クラス走査＋`sPackageManager`＋LSP-A1 `Resources()` 変異 |
| **B9–B14** | `zn_lsp_sepolicy_oracle` / `cfi_shadow` / `lsp_dex2oat_oracle` / `zygisk_sigaction` / `tosya_kernel_hiding` / `tosya_find_user_step` | P0/3–5 | `AppZygote` `unshare_lock_file`/`lsposed_file`/CTS `neverallow`、`CFI Shadow` ゼロ残影（2048 DSO）、`@lsp_dex2oat`、`B12` シグナルハンドラ帰属、**`B13` Tosya 決定論的二重オラクル（`cgroup.events populated=1` によりアンインストール残留誤検知を根絶＋`prioVisibleOther > 0` で `fgetpriority` と分離）**、および新規 **`B14`（`TSY-H1` ゼロ `malloc` `fork()` 4 対 ABBA による Tosya `<10000` 正のステップ検知、`B6` `fgetpriority` と完全分離）** |

### 領域 C / D：VFS メタモジュール・Kasumi API 19・KernelSU 脱獄モード・カーネル基盤（`C1–C9`・`D1–D6`、19 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **C1–C9** | `ksu_erofs_*` / `vfs_mmap` / `renameat2` / `mount_topo` / `global_residue` / `fdinfo_oracle` / `kasumi_dir_lseek` / `kasumi_inotify_fdinfo` | P0–3 | **`C1+/C3+`** 13 ホットスポット＋Kasumi `0xC0000000` 合成 inode 物理上界＋仮想ディレクトリ xattr＋`KASUMI_MAGIC_POS`、**`C6+`** Zygote ゼロダーティ先頭 4KB↔ディスク `pread64`、**`C7`** `O_PATH fdinfo+statfs`、新規 **`C8` Kasumi `SPOOF` 貫通ディレクトリ `lseek(SEEK_END/12)`＋線形 `+1` `d_off`**、および新規 **`C9` `inotify fdinfo` `/data` `sdev:ino` 露出・`fhandle-bytes` 欠落オラクル** |
| **D1–D5** | `appzygote_selinux` / `cross_process_diff` / `selinux` / `prop_integrity` / `kernel_anchor` / `abi_oracle` / `apatch_truncate` | P0/3–5 | `J1` DAC `selinuxfs`、`J2` `AppZygote` 5 次元 `status` ABI、**`D3+`** 全量 150+ `prop_area` 空リーフ墓標＋物理オフセット単調性、**`D2+` 3 プロセスマウント＋5 RO ディレクトリ / 8 ホットスポットハッシュ閉ループ**、`AT_ENTRY`＋`[vdso]`＋`MIDR_EL1`、ガードページ＋`execveat`・ゼロ `malloc` `__NR_truncate` |
| **D6** | `ksu_jailbreak_chronometer` | P0 | **`J6 + J7`（KSU v3.3.1 `selinux_hide` と `soft_restart_fix` を貫通）**：raw `newfstatat` による `/sys/fs/selinux/enforce` VFS `i_mtime` 後発改変断層（`J6` Tier 1）と、Bionic `prop_area` `init.svc.zygote`/`surfaceflinger`/`boot_completed` ソフトリブート世代シリアル監査（単独 `J7` Tier 2） |

---

## 3. クライアント体験と構造化 Markdown レポート

- `HoneypotViewModel + StateFlow` による状態保持、全カード初期折り畳み・展開時ゼロ省略の全フィールド表示、EN/ZH バイリンガル（49 プローブ＋Android 13+ アプリ個別言語設定）、3 段階テーマ＋ダイナミックカラー、HTTPS ホワイトリスト手動 [update.json](update.json) 確認、非同期 `.md` レポート出力を備えています。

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
