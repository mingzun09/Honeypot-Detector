<div align="center">

# 🍯 Honeypot Detector (`v2.1.1`)

**Android 13–18 非 Root サンドボックス向け 決定論的ハニーポットプローブ・システム整合性研究フレームワーク**

[简体中文](README.md) · [English](README.en.md) · [繁體中文](README.zh-TW.md) · **日本語**

[![Android](https://img.shields.io/badge/Android-13%E2%80%9318%20(API%2033%E2%80%9338)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Architecture](https://img.shields.io/badge/Arch-ARM64--v8a-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Sandbox](https://img.shields.io/badge/Sandbox-Non--Root%20%C2%B7%20Seccomp%3D2-0B57D0?style=flat-square)](#1-アーキテクチャとゼロ汚染-6-フェーズパイプライン)
[![UI](https://img.shields.io/badge/UI-Material%203%20Expressive%20%C2%B7%20EN%2FZH%20%C2%B7%20DayNight-D97706?style=flat-square)](#3-クライアント体験と構造化-markdown-レポート)
[![Probes](https://img.shields.io/badge/Probes-43%20Deterministic%20Invariants-126B56?style=flat-square)](#2-4-大技術領域と-43-プローブ一覧)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)
[![Attribution](https://img.shields.io/badge/Generated%20by-Gemini%20Neon%20(Research%20Only)-8B5CF6?style=flat-square)](#免責事項クレジット)

</div>

---

## 免責事項・クレジット

> **本プロジェクトのソースコード、アーキテクチャ設計およびドキュメントはすべて Gemini Neon によって生成されたものであり、Android セキュリティ機構・システム整合性検証原理・マルチベンダー互換性の研究および学習目的のみを意図しています。正式・商用・本番環境向けの検知能力を代表するものではなく、いかなる端末や実行環境の安全性も保証しません。** 本番リスク制御・コンプライアンス認証・法令や規約に反する用途での利用は行わないでください。

---

## 主な特徴

- **ゼロ特権サンドボックス境界**：通常の `u:r:untrusted_app_*` サンドボックス（`Seccomp=2`、非 Root、特殊権限なし）内で完全に動作します。全 43 項目の検知プローブは完全オフラインで実行され、`INTERNET` 権限は設定画面でユーザーが手動で `update.json` を確認する際のみ使用します。Android 13–18、4KB/16KB ページサイズ、ARMv8–v9（PAC/TBI/MTE/BTI）に対応。
- **43 種類の決定論的ハニーポット不変量**：脆弱なパッケージ名・パスブラックリストやノイズの大きい全体タイミング計測を排し、**TEE / KeyMint / RKP / CRL / OMK**、**Zygisk Next 1.5.x / LSPosed v2.2.x / Bionic / HMA-OSS**、**VFS / EROFS / メタモジュール**、**KernelSU 脱獄モード（`late-load` / `selinux_hide` / `soft_reboot` / `soft_restart_fix` / `prop_area`）** の 4 領域を網羅し、全プローブで完全な `rawEvidence` JSON を出力します。
- **オフライン証明書チェーン検証 & Keystore2 Binder オラクル**：2016–2026 Google 公式ハードウェアルート（PQC CA1 含む）および **1,822 件の Google 公式 CRL スナップショット**を内蔵。RKP `ProvisioningInfo (OID .30)` の依存ゼロ CBOR デコード、API 36+ `KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH)` 暗号学的検証、6 状態 **`NATIVE_GREEN` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)`** 判定、さらに `libbinder_ndk` 直結の **`A9`** 合成ハンドル・例外チェーン指紋検出を搭載。
- **Material 3 Expressive クライアント**：ハニーポット型アダプティブアイコン（Material You モノクロ対応）、折り畳みカード展開による全生データ表示、システム追従 EN/ZH バイリンガル UI、ライト/ダーク/システム切替＋ダイナミックカラー、手動 `update.json` 更新確認、`FileProvider` 経由の構造化 `.md` レポート出力に対応。

---

## 1. アーキテクチャとゼロ汚染 6 フェーズパイプライン

プローブ間でのページテーブル・`smaps` CoW・Bionic Linker ヒープ・`atexit`・KeyMint スロットの相互汚染を防ぐため、`v2.1.1` は **6 段階「集約スナップショット＋分離プローブ」パイプライン（Phase 0 → Phase 5）** を採用しています：

- **Phase 0（集約・読み取り専用スナップショット）**：ARM64 raw `svc #0` により `smaps`/`maps`/`auxv`/`mountinfo`/`fd`/`dl_iterate_phdr`/`property_info` を凍結し、`B1`・`B3`・`B4`・`B10`・`C6`・`D3`・`D6 (J6/J7)` を実行後、Phase 0b で `.text` バイト照合と全 GOT 監査（`B5`）を実施。
- **Phase 1（集約・有界 RO VFS 走査）**：単一の `getdents64` + `statx(ALL|MNT_ID|MNT_ID_UNIQUE)` + `statfs` + `O_PATH` で `C1`・`C3`・`C5` を評価。
- **Phase 2（集約・KeyMint マトリクス & ART/PMS 監査）**：`A1`・`A2`・`A3`・`A7`・`A8`・`B7`・`B8` を評価。
- **Phase 3（分離・低〜中副作用プローブ）**：`A4`・`B11`・`C2`・`C4`・`B6`・`D2S`。
- **Phase 4（分離・高副作用強隔離）**：KeyMint は `A6 → A5 → A9` の直列実行、`D4`・`D1A`・`D5` は独立した使い捨て `fork()` 子プロセスで実行。
- **Phase 5（分離・クロスプロセス対照）**：UI レス短命プロセス `:probe_b2`（`B2`）および `AppZygote (u:r:app_zygote)` + `IsolatedProcess`（`B9`・`D1`・`D2`）。

---

## 2. 4 大技術領域と 43 プローブ一覧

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
| **A8** | `att_rkp_crl_egreen` | P2 | RKP `ProvisioningInfo (OID .30)` CBOR デコード、1,822 件 Google CRL、VINTF なしオフライン `local_rkp` 照合、API 36+ `MODULE_HASH` 検証および **6 状態 `NATIVE_GREEN / eGreen / fOrange` 判定** |
| **A9** | `att_omk_binder_oracle` | P4 | `libbinder_ndk` 直結オラクル：合成 `IKeystoreOperation` `abort()->finish()` 空例外メッセージ（`OMK-1`）、非 AOSP `keystore2/src/db.rs`・`importWrappedKey` 固有書式（`OMK-2`）、15×16B `AES-GCM update()` 人工遅延フロア（`OMK-4`）、Qualcomm QTI 17 スロット／`MIN_SECONDS_BETWEEN_OPS` 差分（`OMK-5`） |

### 領域 B：Zygisk Next / LSPosed / Bionic / ART / HMA-OSS（`B1–B11`、15 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **B1–B5** | `zygisk_smaps` / `linker_lifo` / `atexit` / `anon_elf` / `elf_*` | P0/P5 | コア ELF `r-xp`/`RELRO` ゼロダーティ＋ZN-4 シャドウ VMA、`:probe_b2` LIFO、`atexit` 再圧縮代数、VMA↔Linker 閉ループ＋ZN-3/ZN-5＋LSP-A2 `mlock` トランポリン、`.text` 照合・全 256 ライブラリ GOT 監査 |
| **B6–B8** | `ksu_priority_inline` / `hma_*` / `zygisk_art_*` | P2/P3 | 非降格 `setpriority(-20)`＋生存アンカー UID、`Settings↔adbd` スプリットブレイン、PMS 単調性、ART `Modifier.isNative`・LSP-A1 `Resources()` コンストラクタ変異検出 |
| **B9** | `zn_lsp_sepolicy_oracle` | P5 | `AppZygote` 動的 `selinuxfs` による `unshare_lock_file` / `lsposed_file` および AOSP CTS `neverallow` 違反エッジ検出 |
| **B10 / B11** | `zygisk_cfi_shadow` / `lsp_dex2oat_oracle` | P0/P3 | `[anon:cfi shadow]` の `mincore()` ゼロ残影（ZN 内蔵リンカ自己アンロード貫通）；`@lsp_dex2oat<stat_hex>` 抽象ソケットオラクル |

### 領域 C / D：VFS メタモジュール・KernelSU 脱獄モード・カーネル基盤（`C1–C6`・`D1–D6`、16 プローブ）

| 番号 | プローブ ID | フェーズ | 主な不変量とハニーポット原理 |
| :--- | :--- | :---: | :--- |
| **C1–C6** | `ksu_erofs_*` / `vfs_mmap` / `renameat2` / `mount_topo` / `global_residue` | P0–3 | 純 EROFS `statx`/`getdents64`/`O_PATH`、隔離 `mmap+W_OK`、`renameat2` `-EXDEV`、OEM RO Overlay ホワイトリスト、Linux 6.8+ `STATX_MNT_ID_UNIQUE` 後置マウント逆転・グローバル `debugfs`/`tmpfs` 残痕 |
| **D1–D5** | `appzygote_selinux` / `cross_process_diff` / `selinux` / `prop_integrity` / `kernel_anchor` / `abi_oracle` / `apatch_truncate` | P0/3–5 | `J1` DAC 全読取可 `selinuxfs`、`J2` `AppZygote` 5 次元 `status` ABI とサイレントポリシー更新乖離（`avd.seqno>=4 && policyload==0`）、`J3` `prop_area` 空リーフ墓標、`J4` 3 プロセスマウントハッシュ閉ループ、`AT_ENTRY`＋3 部 `[vdso]`＋`MIDR_EL1`、ガードページ＋`execveat`・APatch `__NR_truncate` |
| **D6** | `ksu_jailbreak_chronometer` | P0 | **`J6 + J7`（KSU v3.3.1 `selinux_hide` と `soft_restart_fix` を貫通）**：raw `newfstatat` による `/sys/fs/selinux/enforce` VFS `i_mtime` 後発改変断層（`J6`）と、Bionic `prop_area` の `init.svc.zygote` + `init.svc.surfaceflinger` + `sys.boot_completed` ソフトリブート世代シリアル監査（`J7`） |

---

## 3. クライアント体験と構造化 Markdown レポート

- 全カード初期折り畳み・展開時ゼロ省略の全フィールド表示、EN/ZH バイリンガル（130 UI 文字列＋43 プローブ）、3 段階テーマ＋ダイナミックカラー、設定画面からの手動 [update.json](update.json) 更新確認、`FileProvider` による構造化 `.md` レポート出力を備えています。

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
