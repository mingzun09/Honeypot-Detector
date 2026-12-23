# Honeypot Detector v2.1 アーキテクチャ設計・ハニーポットプローブ原理・互換性詳解

[简体中文](ARCHITECTURE_AND_PROBES.md) · [English](ARCHITECTURE_AND_PROBES.en.md) · [繁體中文](ARCHITECTURE_AND_PROBES.zh-TW.md) · **日本語**

> **免責事項**：本プロジェクトおよび全設計ドキュメント・実装は **Gemini Neon** によって生成されており、**セキュリティ研究および学習目的のみを意図しています。正式な検知能力を代表するものではありません**。

---

## 1. 自己汚染分析と 6 フェーズ実行パイプライン

非 Root `untrusted_app` サンドボックス内で複数プローブを無秩序に実行すると、深刻な**自己汚染（Self-Pollution）**が発生します：
1. 先に `fork()` やディスク `.so` への `mmap(PROT_READ)` を行うと、親プロセスのページテーブル・`smaps` CoW カウンタ・VMA 配置が変化し、後続の `B1`/`B4` メモリ監査を汚染します；
2. メインプロセスで `dlopen()` を呼ぶと `solist`・`[anon:linker_alloc]` 空きリスト・ダーティページが恒久変化し、UI プロセスの Compose/Skia/Vulkan も Linker スロットを事前消費します；
3. 自 UID に対する `setpriority(PRIO_USER, my_uid, +10)` は権限不要で優先度を恒久低下させます（代わりに `-20` を渡すことで `find_user()` 通過後に `-EACCES` を得てゼロ副作用観測を実現）；
4. 並列 `Signature.initSign()` スロット負荷試験を通常の KeyMint 証明より先に実行すると、セキュアエレメントの LRU 追い出しを引き起こします。

そのため `v2.1.1` では [hb_engine.c](../native-core/src/hb_engine.c)・[hb_snapshot.c](../native-core/src/hb_snapshot.c)・[MainActivity.kt](../app/src/main/java/com/scdetector/app/MainActivity.kt) にて以下のトポロジ順序を厳格適用しています：

| フェーズ | モード | 実行内容と隔離機構 | 消費プローブ |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 集約 | ARM64 raw `svc #0` のみ使用（ユーザー空間 `libc` Hook を回避）し、最初に `/proc/self/smaps`・`maps`・`auxv`・`mountinfo`/`mounts`/`mountstats`・`/proc/self/fd`・`dl_iterate_phdr`・`/dev/__properties__/property_info` を凍結 | `B1`, `B3`, `B4`, `B5(GOT/Env)`, `C6`, `D3`, `D6` |
| **Phase 0b** | 集約 | Phase 0a 凍結後にコアシステム ELF を順次 `mmap(PROT_READ)` して `.text` をバイト比較し即座に `munmap` | `B5(.text)` |
| **Phase 1** | 集約 | `mountinfo` を再利用して RO パーティションを有界走査（`getdents64` + `statx` + `statfs` + `O_PATH readlink` + `lgetxattr`）し Phase 3 用サンプルを収集 | `C1`, `C3`, `C5` |
| **Phase 2** | 集約 | 標準 KeyMint マトリクス（TEE EC×2 / RSA-2048 / StrongBox EC / `AttestKey` / `DeviceProps` / `K_sentinel`）を一括生成し ART / PMS / Settings を読み取り専用監査 | `A1`, `A2`, `A3`, `A7`, `A8`, `B7`, `B8` |
| **Phase 3** | 分離 | 低〜中副作用プローブ：`A4`（Native `libbinder_ndk`）、`B11`（`@lsp_dex2oat` ソケット）、`C2`（使い捨て `fork()` 子プロセス内 `mmap` + `W_OK`）、`C4`（`renameat2`）、`B6`（`setpriority(-20)` + アンカー UID）、`D2S`（SELinux 強制状態） | `A4`, `B11`, `C2`, `C4`, `B6`, `D2S` |
| **Phase 4** | 分離 | 高副作用強隔離：KeyMint は `A6 → A5 → A9` の厳格直列実行（`finally` で全ハンドル解放・一時鍵削除）；`D4`（`MIDR_EL1`）・`D1A`（`PROT_NONE` ガードページ + `SIGSYS`）・`D5`（32MB コールドページ + `__NR_truncate`）は独立した使い捨て `fork()` 子プロセスで実行 | `A6`, `A5`, `A9`, `D4`, `D1A`, `D5` |
| **Phase 5** | 分離 | クロスプロセス隔離：`B2` は短命 UI レス `:probe_b2` で実行；`B9`/`D1`/`D2` は正規 `AppZygote`（`u:r:app_zygote:s0`）と `IsolatedProcess`（`u:r:isolated_app:s0`）で実行 | `B2`, `B9`, `D1`, `D2` |

---

## 2. 4 大技術領域のプローブ原理解説

### 領域 A：TEE / KeyMint / Keystore2 整合性（`A1–A9`）

- **`A1`（`PURPOSE_ATTEST_KEY` 二重エンジン整合性・クロスレベル隔離）**：同一 TEE 内の通常鍵 `K_norm` と `setAttestKeyAlias("K_attest")` 署名鍵 `K_child` の検証・`BasicConstraints(cA=true)`（MediaTek KeyMint 3.0 テンプレート例外対応）・バージョン・`RootOfTrust`・`Tag 724`・`Tag 701` を比較し、混合用途と TEE→StrongBox クロスレベル署名の拒否を確認。
- **`A2`（証明書チェーン暗号・RFC 5280 `AKI↔SKI`・4 次元 StrongBox・クロスアルゴリズム）**：2016–2026 Google 公式ルート（PQC CA1 含む）を固定し、非 GMS Huawei CBG Root と Xiaomi `-74` を適切に除外；全階層の `AKI↔SKI` 連鎖、4 次元 StrongBox 宣言照合＋非証明 StrongBox 生存確認、長期 Factory EC 中間証による RSA 署名禁止を検証。
- **`A3`（正規 DER・`Tag 709/724`・`Tag 710–717`・ヘッドレス Vulkan 物理 GPU）**：独自 ASN.1 DER パーサでタグ昇順・最短長エンコードを監査し、`setDevicePropertiesAttestationIncluded(true)` のサイレント剥離検出および `libvulkan.so` 物理 GPU `vendorID` との整合性を確認。
- **`A4`（Native `libbinder_ndk` `IKeystoreService` Stable AIDL 監査）**：`getInterfaceVersion (0x00ffffff)` と `getInterfaceHash (0x00fffffe)` によりサービスおよび TEE/StrongBox ハンドルの同源性とシングルトン性を検証。
- **`A5` / `A6`（KeyMint 境界・StrongBox 制約）**：`A6` で `0/128/129/512/4096B` チャレンジ境界・`setMaxUsageCount(1)`・`RSA-OAEP`/`X25519`/`Ed25519`/`ORIGIN_IMPORTED` を確認し、`A5` で StrongBox 禁止アルゴリズムと 8 並列 LRU スロット追い出しを検証。
- **`A7`（`RootOfTrust`・同パーティション SPL・時間因果律・永続センチネル `K_sentinel`）**：パーティション内 SPL 整合、証明書 SPL が `max(ro.build.date.utc, ro.vendor.build.date.utc)` より 90 日超先行する時間因果律異常（Tier 2）、OMK `service.sh` 固有の `sys.usb.adb.disabled == " "`（`0x20`、Tier 1）、および永続鍵 `hb_sentinel_v2` の不変性を検証。
- **`A8`（RKP `ProvisioningInfo` CBOR・Google 公式 CRL・API 36 `MODULE_HASH`・6 状態判別）**：RKP `OID .30` のゼロ依存 CBOR 解析、1,822 件 Google 公式 CRL（`f92009e853b6b045` 期限切れ免除付き）、`vintfRkpTee == false` 下での期限切れ RKP 鎖（静的 `omk-local-rkp`）検出、API 36+ `KeyStoreManager MODULE_HASH` 照合により 6 状態 `NATIVE_GREEN / eGreen / fOrange` を出力。
- **`A9`（Keystore2 合成ハンドル・例外チェーンハニーポット — `OMK-1`/`OMK-2`/`OMK-4`/`OMK-5`）**：
  - `OMK-1`（Tier 1）：EC-P256 `IKeystoreOperation` を `abort()` した後に同一ハンドルへ `finish()` を呼び出し、OMK `injector` 合成キャリアが短絡返却する空メッセージ `EX_SERVICE_SPECIFIC(-28)`（`psz <= 24 B`、`getMissRawLen >= 20` ガード付き）を捕捉；
  - `OMK-2`（Tier 1）：`getKeyEntry`/`deleteKey`・`importWrappedKey(blob=null)` の例外文字列から AOSP Android 12–18 に存在しない `keystore2/src/db.rs` と `alias_present=... blob_present=...` を検出（Android 16/17 純正の `Update failed for AppUid(...)` は OnePlus 15 実測に基づき除外済み）；
  - `OMK-4`（Tier 2）：15×16B `AES-128-GCM update()` 直接呼び出しで `ta_operation_delay_ms = [9, 21]` の人工遅延フロアを捕捉；
  - `OMK-5`（Tier 2、Qualcomm SoC 限定）：`Vulkan GPU 0x5143` + `kmVer=100` 下で 17 スロット並列と `TAG_MIN_SECONDS_BETWEEN_OPS` 差分を検証。

### 領域 B：Zygisk Next / LSPosed / Bionic Linker / ART / `system_server`（`B1–B11`）

- **`B1`–`B5`**：コア 6 ELF の `r-xp`/`PT_GNU_RELRO` ゼロダーティ＋ARMv9 BTI＋**ZN-4 シャドウバックアップ VMA**、`:probe_b2` LIFO、`[anon:atexit handlers]` 再圧縮代数、VMA↔Linker 閉ループ＋**ZN-3/ZN-5**＋**LSP-A2 `mlock` トランポリン／4 ページダーティ `---p` 罠 VMA**、`.text` バイト比較・全 256 ELF GOT・密封 `memfd`・`SO_PEERCRED uid==0`。
- **`B6`–`B8`**：非降格 `setpriority(-20)`＋生存アンカー UID、`Settings↔adbd` スプリットブレインと `InstallSourceInfo`、PMS 単調性・WebView 逆引き・ART `Modifier.isNative`・**LSP-A1 `Resources()` コンストラクタ `PROTECTED` 変異**。
- **`B9`（`ZN-1` + `LSP-B2`）**：`AppZygote` 動的 `selinuxfs` で `unshare_lock_file`・`lsposed_file`・CTS `neverallow` 違反エッジを検出（AOSP 純正 `zygote:self execmem` は除外）。
- **`B10`（`ZN-2`）**：`mincore()` で常駐 `[anon:cfi shadow]` ページのみ走査し、自己アンロード後も残存する孤立 `0x0001` 顆粒を検出。
- **`B11`（`LSP-B1` + `LSP-B3`）**：`@lsp_dex2oat<stat_hex>` 抽象ソケットの `EACCES` vs `ECONNREFUSED` 差を検出（SELinux 制限環境では `UNAVAILABLE` へ安全降格）。

### 領域 C / D：VFS メタモジュール・KernelSU 脱獄モード・カーネル基盤（`C1–C6`・`D1–D6`）

- **`C1`–`C6`**：純 EROFS `statx` 属性マスク `0x14`/`IMMUTABLE`/`!BTIME`/`st_ctim`、子プロセス `mmap+W_OK`、EROFS `getdents64`/`O_PATH`、`renameat2` `-EXDEV`、4 条件 OEM RO Overlay ホワイトリスト、Linux 6.8+ `STATX_MNT_ID_UNIQUE` 後置マウント逆転・グローバル `debugfs`/`tmpfs` 残痕。
- **`D1`–`D5`**：`AppZygote` `selinuxfs` 5 次元 `status` ABI・3 プロセスマウントハッシュ閉ループ、`property_info` 差分・`ro.*` `serial`、`AT_ENTRY`・3 部 `[vdso]`・`MIDR_EL1`、ガードページ＋`execveat(281)`、APatch `__NR_truncate(45)`。
- **KernelSU 脱獄モード強化（`J1–J7`）**：
  - `J1 (D2S)`：DAC 全読取可 `selinuxfs` の `openat(O_RDONLY)` による Permissive 確定検知；
  - `J2 (D1)`：`avd.seqno == status.policyload`（OPPO `PLN110` 実測 `seq=16 vs rdPl=0` に基づく `avd.seqno >= 4 && status.policyload == 0` サイレント更新乖離を含む）；
  - `J3 (D3)`：`ro.boot.selinux=permissive` と `prop_area` 空リーフ墓標；
  - `J4 (D2)`：3 プロセス RO マウントハッシュ閉ループ；
  - `J5 (C5)`：`STATX_MNT_ID_UNIQUE` 後置マウント逆転；
  - **`J6 / J7 (D6, `ksu_jailbreak_chronometer`)`**：KernelSU `v3.3.1+` の `selinux_hide`（バックアップ `policydb` + `fake_status`）と `soft_restart_fix`（PID ラップ）の併用を貫通：raw `newfstatat` で `/sys/fs/selinux/enforce` VFS `i_mtime` と `class`/`booleans`/`policy`・`boot_epoch` の後発改変断層を検知（`J6`）し、Bionic `prop_area` で `init.svc.zygote`（`cnt >= 3`）+ `init.svc.surfaceflinger`（`cnt >= 3`）+ `sys.boot_completed`（`cnt >= 1`）と未再起動 `statsd`/`tombstoned`（`cnt == 0`）のソフトリブート世代指紋を監査（`J7`）。

---

## 3. 意図的に除外した不安定・到達不能手法

- `openat2 (#437)`・`statmount (#457)`・`listmount (#458)`・`lsm_set_self_attr (#460)`・`add_key`/`keyctl`・`name_to_handle_at`（`Seccomp=2` により `SIGSYS`）；
- 一般 `untrusted_app` からの `/sys/fs/selinux/status`・`/proc/version`・`/proc/keys`・`/proc/modules`・`/proc/net/unix`・`/data/adb/*` 直読（SELinux `EACCES`）；
- 無指向グローバル時間側チャネル、`uname` の `-ab` 強制、単点 `st_blocks == 0`、単点 `first_api_level >= 34 && FACTORY`、脆弱なパッケージ名・パスブラックリスト。
