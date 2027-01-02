# Honeypot Detector v2.6 アーキテクチャ設計・ハニーポットプローブ原理・互換性詳解

[简体中文](ARCHITECTURE_AND_PROBES.md) · [English](ARCHITECTURE_AND_PROBES.en.md) · [繁體中文](ARCHITECTURE_AND_PROBES.zh-TW.md) · **日本語**

> **免責事項**：本プロジェクトおよび全設計ドキュメント・実装は **Gemini Neon** によって生成されており、**セキュリティ研究および学習目的のみを意図しています。正式な検知能力を代表するものではありません**。
>
> **読み方**：各検査はアプリ内に表示される**中立的な検査項目名と表示 ID** を見出しとし、検査の考え方・主要な検証・互換性とフォールバックを説明します。検査は純正システムの挙動では起こり得ない矛盾のみを扱い、特定のツールを対象にしたり名指ししたりしません。

---

## 1. 自己汚染分析と 6 フェーズ実行パイプライン

非 Root の通常アプリサンドボックスで複数の検査を無秩序に実行すると、深刻な**自己汚染（Self-Pollution）**が発生します：

1. 先に `fork()` やディスク `.so` への `mmap(PROT_READ)` を行うと、親プロセスのページテーブル・`smaps` のコピーオンライト計数・メモリマップ配置が変化し、後続のメモリ系検査を汚染します；
2. メインプロセスで `dlopen()` を呼ぶとリンカの読込済リスト・`[anon:linker_alloc]` 空きリスト・ダーティページが恒久的に変化し、UI プロセスでは Compose / Skia / Vulkan もリンカスロットを事前に消費します；
3. 自 UID への `setpriority(PRIO_USER, my_uid, +10)` は優先度を恒久的に下げます（代わりに `-20` を渡すと `find_user()` 通過後に `-EACCES` となり、副作用ゼロで同等の観測ができます）；
4. 並列 `Signature.initSign()` のスロット負荷試験を通常の鍵証明より先に実行すると、セキュアエレメントの LRU 追い出しが発生します。

そのため `v2.6.8` ではゼロ STL C++20 ネイティブコア [hb_engine.cpp](../native-core/src/hb_engine.cpp)・[hb_snapshot.cpp](../native-core/src/hb_snapshot.cpp)・[hb_arch_syscall.hpp](../native-core/src/hb_arch_syscall.hpp) と [HoneypotViewModel.kt](../app/src/main/java/com/scdetector/app/HoneypotViewModel.kt) にて以下の順序を厳格に適用し（`arm64-v8a`/`armeabi-v7a`/`x86_64` 対応）、Phase 0–1 で現場を凍結した後にエンジン単位のウォッチドッグ保護下で独立エンジンを並列実行するとともに、ネイティブ `fork()` タイムアウト回収と RKP ネットワークタイムアウト時の `setAttestKeyAlias` 適応高速化を行います：

| フェーズ | モード | 実行内容と隔離機構 | 対象の検査 |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 集約 | ARM64 直接システムコール（`svc #0`）のみで `smaps` / `maps` / `auxv` / `mountinfo` / `fd` / `dl_iterate_phdr` / `property_info` を最初に凍結 | `B1`, `B3`, `B4`, `B5`（ジャンプテーブル／環境）, `B10`, `B12`, `C6`, `D3`, `D6` |
| **Phase 0b** | 集約 | 凍結後にコアシステムライブラリのディスク上のコード（上限 32MB、`libart.so` 全体）を比較し即座に `munmap` | `B5`（コード） |
| **Phase 1** | 集約 | RO パーティションの単一有界走査（`getdents64` + `statx` + `statfs` + `O_PATH` `readlink` / `fdinfo` / `statfs` + `lgetxattr` / `llistxattr` + 非制限ホットスポット + ディレクトリ `lseek`） | `C1`, `C3`, `C5`, `C7`, `C8` |
| **Phase 2** | 集約 | 標準鍵マトリクスを一度生成し、ランタイム・パッケージ管理・設定を読み取り専用で監査（失効リストと VINTF はプロセス単位でキャッシュ） | `A1`, `A2`, `A3`, `A7`, `A8`, `B7`, `B8`, `B8A` |
| **Phase 3** | 分離 | 低副作用の単点検査：`A4`・`B11`・`C2`（ゼロ `malloc` 使い捨て子プロセス）・`C4`・`C9`・`B6`（コンテキストスイッチロックステップ含む）・`D2S` | `A4`, `B11`, `C2`, `C4`, `C9`, `B6`, `D2S` |
| **Phase 4** | 分離 | 鍵検査は `A6 → A5 → A9 → A10` の直列実行；`D4`・`D1A`・`D5`（ゼロ `malloc`）・`B14`（`CPU 0` 固定 ABBA + 64 回校正・1.5 秒上限）は独立した使い捨て `fork()` 子プロセスで実行 | `A6`, `A5`, `A9`, `A10`, `D4`, `D1A`, `D5`, `B14` |
| **Phase 5** | 分離 | クロスプロセス隔離・非同期チャネル（バックグラウンドスレッド IPC）：`A11`（メイン／隔離の二視点）、`:probe_b2`（`B2`）、名前長 46 バイトの初期プロセス（`B15`）、インストールセッション・サイドロード記録監査（`B16`）、`B16` と並列採取する 5 チャネルのクロスサービス可視性・設定台帳監査（`B18`；`B17` は `B8`/`B16`/`B18` 採取完了後に実行して PMS 競合を防ぎ結果を `B18` へ相関連携）、隔離 Zygote + 隔離プロセス（`B9` / `B13` / `D1` / `D2`） | `A11`, `B2`, `B9`, `B13`, `B15`, `B16`, `B17`, `B18`, `D1`, `D2` |

---

## 2. 4 大技術領域の検査原理

### 領域 A：ハードウェア証明と鍵チェーン（14 項目）

- **`A1` 証明鍵二重エンジン整合性・クロスレベル隔離（`att_attest_key_split`）**：一部のソフトウェアエミュレーションは通常鍵では実ハードウェアを透過して証明書を再署名しますが、証明鍵ではハードウェア秘密鍵を取り出せずソフトウェアエンジンに切り替えるため、同一 TEE 内に「2 つのエンジン」の痕跡が残ります。`K_norm` と `setAttestKeyAlias` で署名した `K_child` の検証・`BasicConstraints(cA=true)`（MediaTek KeyMint 3.0 テンプレートは免除）・バージョン・`RootOfTrust`・`Tag 724`・`Tag 701` を比較し、混合用途と TEE→StrongBox クロスレベル発行の拒否も確認します。
- **`A2` ハードウェア証明書チェーン署名・信頼ルート検証（`att_chain_root`）**：2016–2026 Google 公式ルート（ポスト量子ルート含む）を固定し、全階層の `AKI ↔ SKI` を検証。Huawei 非 GMS 独自ルートと Xiaomi `-74` 未プロビジョニング状態を識別します。
- **`A2` 複数鍵マトリクス・セキュアチップ宣言整合性（`att_multikey_matrix`）**：`FEATURE_STRONGBOX_KEYSTORE`・ベンダー権限ファイル・VINTF・StrongBox 実到達性を照合（世代差を許容）。TEE / StrongBox 中間証明書の分離と長期 Factory EC 中間証明書による RSA 署名禁止を確認し、非証明の生存確認で「未プロビジョニング」と「故障／ソフト化」を区別します。
- **`A3` ハードウェア証明 DER 構造・拡張フィールド検証（`att_der_structure`）**：厳格な ASN.1 DER パーサで `AuthorizationList` タグの昇順と最短長を検証。`softwareEnforced` / `hardwareEnforced` いずれの 32 バイト `Tag 724` も受理し、Android ≤ 15 では `Tag 709` を免除します。
- **`A3` デバイス属性証明・物理 GPU 整合性（`att_device_props_gpu`）**：`setDevicePropertiesAttestationIncluded(true)` が `-66` なら降格、**成功したのに Tag 710–717 が皆無**ならプロトコル違反。ヘッドレス `libvulkan.so` で実 GPU の `vendorID` を取得しブランド／機種と照合します。
- **`A4` ネイティブ鍵ストア AIDL メタデータ・ハンドル単一性（`att_binder_aidl`）**：`libbinder_ndk` 経由で `getInterfaceVersion (0x00ffffff)` / `getInterfaceHash (0x00fffffe)` を送り、サービスと TEE / StrongBox ハンドルの同源性と `getSecurityLevel(TEE)` の単一性を確認します。
- **`A5` StrongBox 禁止アルゴリズム・ハードウェア制約（`att_strongbox_limits`）**：StrongBox が拒否すべきアルゴリズム（RSA-4096 / X25519、EC P-384 はヒューリスティック）を要求し、`finally` で全一時鍵を破棄します。
- **`A6` 鍵証明プロトコル境界・単回使用制約（`att_keymint_bounds`）**：`0B` / `128B` / `129B` チャレンジ境界、`setMaxUsageCount(1)`、`X25519`、`ORIGIN_IMPORTED` を検証します。
- **`A7` 信頼ルートダイジェスト・同源セキュリティパッチ整合性（`att_rot_vbmeta`）**：同一パーティション内でのみパッチを比較し、信頼ルートの起動鍵／ダイジェストと `ro.boot.*` を照合。証明書パッチが ROM ビルド日時より 90 日超先行すれば Tier 2、`sys.usb.adb.disabled` が空白文字のみ（`0x20`）なら Tier 1（プロパティ書換スクリプトの痕跡）。
- **`A7` 永続センチネル鍵チェーン不変性監視（`att_sentinel_immutability`）**：初回に `hb_sentinel_v2` を生成してチェーン SHA-256 を記録し、毎回比較・署名検証します。
- **`A8` リモートプロビジョニング・失効・起動状態判定（`att_rkp_crl_egreen`）**：依存ゼロ CBOR で `ProvisioningInfo (OID .30)` を解析。1,828 件の公式失効スナップショット（旧ルート `f92009e853b6b045` の非リーフ期限切れ免除に準拠）を照合し、Android 16/17 では `getSupplementaryAttestationInfo(MODULE_HASH)` を `Tag 724` と `/apex/apex-info-list.xml` で閉ループ検証。`NATIVE_GREEN` / `SELF_SIGNED_YELLOW` / `NATIVE_ORANGE` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)` / `FAILED_RED` の 6 状態を出力します。
- **`A9` 鍵ストア操作ハンドルライフサイクル・例外チェーン整合性（`att_binder_lifecycle`）**：合成操作ハンドル（`abort()` 後の `finish()` が空ボディの `-28`、Tier 1）、AOSP に存在しない異源エラー形式（Tier 1、純正の `Update failed for AppUid(...)` は除外）、`TAG_EARLY_BOOT_ONLY` の `-73` 必須（Tier 1）、Binder 往復基準で正規化した AES-GCM の人工遅延下限（Tier 2）、Qualcomm 限定の 17/35 スロット差分（Tier 2）。
- **`A10` 鍵特性閉ループ・ラップ鍵インポート差分（`att_char_wrap_diff`）**：`H1` / `H1b` は `getKeyEntry()` で内部ハードウェア特性を取得し証明書・EC / AES 特性と照合、`H3a` は CTS `SecureKeyWrapper` インポート差分、`H4a` は 2 経路での `setMaxUsageCount(1)` 一致性を比較します。
- **`A11` 生体認証ハードウェア鍵プロトコル・境界検証（`biometric_key_protocol`）**：公式 `Tencent/soter`（`:soter-core`、BSD-3-Clause）をオフライン統合し、証明書モード・Treble 前・Treble 実装に対応。`S1` / `S1b` は純 BigInteger RSASSA-PSS 検証と偽造特徴、`S2` は固定優先度の VINTF HAL（`vendor.xiaomi.hardware.soterservice` 含む）・AuthKey 検証・challenge / UID による判定（Qualcomm の拒否 `-26`、MediaTek Trustonic のゼロ指紋 `fid='0'`、署名検証済みの非 Qualcomm `ut_TEE` キャッシュ数値 `fid` はいずれも正常とし、双方向の HAL 矛盾や Qualcomm 未認証署名は Tier 1 で拒否）、`S3a` / `S3b` は引数境界、`S4` は 3 者 `cpu_id` 閉ループとバイナリ／「ASCII 16 進 + `\0`」エンコードの自動正規化、`S5`–`S7` は UID・署名チェーン・可視性閉ループ、`S8` は TA 生存判定（旧インターフェースの空値は無視）、`S9`–`S11` は SDK 照合・HAL サービス状態・凍結／ディスク APK 監査。さらに `C3` / `C5` / `D2` / `B16` / `B18` と連携し、サービス隠蔽で「非対応」を装う状態を Tier 1（`FROZEN_OR_HIDDEN`）に格上げします。

### 領域 B：ランタイム・プロセスメモリ・システムサービス（24 項目）

- **`B1` コア共有ライブラリのダーティページ・RELRO・BTI 整合性（`elf_smaps_relro_bti`）**：Zygote プリロードの 6 コアライブラリで `r-xp` ダーティゼロ、`PT_GNU_RELRO` のプライベートダーティゼロ、ARMv9 BTI と `VmFlags: bt` の一致を確認し、RELRO 匿名化と同一 inode の孤立 `---p` シャドウバックアップも検出します。
- **`B2` 隔離プロセスのリンカスロット割当・匿名ページ検証（`isolated_linker_alloc`）**：UI レス短命プロセスで 16KB 空ライブラリを 2 つ読み込み、`solist` 計数・LIFO スロット再利用・匿名実行ページを観測します。
- **`B3` プロセス終了コールバック表ポインタ正当性・再圧縮代数（`bionic_atexit_audit`）**：PAC / TBI / MTE を除去した上で 24 バイトのコールバック項目が登録済みコード内にあることと、`ページサイズ / 24` に基づく `recompact()` 規則を検証します。
- **`B4` メモリマップ・リンカ閉ループと隠蔽イメージ監査（`vma_linker_closure`）**：本物の JIT は `MAP_SHARED` かつ同一 inode の `/memfd:jit*` と対になる必要があります。未登録 ELF、ヘッダ消去 3 セグメント、特殊ラベル付き匿名 TLS ページ、`"/jit-cache"` 幻影パス、`mlock` トランポリン、4 ページダーティ `---p` 罠マップを検出します（`mincore()` + 安全なパイプ読取）。
- **`B5` コア共有ライブラリのコードセグメント ディスク・メモリ整合性（`core_elf_text_audit`）**：コア `.text`（最大 32MB）をバイト単位で比較します。
- **`B5` 全シンボルジャンプテーブル・GOT 帰属監査（`full_elf_got_audit`）**：最大 2,048 ライブラリの `DT_RELA`/`DT_REL` `JUMP_SLOT` と `GLOB_DAT`（`STT_FUNC`）を監査し、重要ラッパーの入口を `dladdr` で確認します。
- **`B5` プロセス FD・匿名メモリファイル・ソケット環境（`proc_fd_memfd_env`）**：読み取り専用で封印された非 JIT `memfd` と `SO_PEERCRED uid == 0` ソケット（Tier 2）に加え、カーネル匿名ドライバ FD と実パスを偽装する匿名ラッパー FD（`ANON_INODE_FS_MAGIC`／`st_rdev == 0`、Tier 1）を検証します。
- **`B6` ユーザープロセス優先度システムコール双方向整合性（`user_prio_consistency`）**：非降格 `setpriority(-20)` の双方向比較に加え、`voluntary_ctxt_switches` ロックステップでユーザー空間通知による横取りを識別します——純正では 32 回で増分 `0`、横取り時は `>= 28`（実機 `32/32` 対 `getpid` の `0/0`）。
- **`B6` 稼働中システムアンカー UID 優先度照会（`live_anchor_prio`）**：必ず稼働しているシステムコンポーネント UID の優先度を照会します。
- **`B7` デバッグ設定整合性・インストール元署名閉ループ（`debug_settings_install_src`）**：`ADB_ENABLED`（`call` / `query`）↔ `init.svc.adbd` ↔ `USB_STATE` と `InstallSourceInfo` 署名閉ループ。Android 17+ の純正秘匿時は自動スキップ。
- **`B8` マルチシステムサービスのパッケージ可視性・一覧単調性（`multiservice_pkg_matrix`）**：パッケージ管理の等価クラス、WebView 逆引き、ランチャー／メディア／IME／ユーザー補助のクロスサービス可視性。
- **`B8A` ランタイムコアメソッドフラグ・コンストラクタ整合性（`runtime_method_ctor`）**：`Modifier.isNative` の反転と `Resources()` / `TypedArray` コンストラクタの `PROTECTED` 化。
- **`B8A` システムサービス Binder・マネージャープロキシ整合性（`service_binder_proxy`）**：OEM `PackageManager` 親クラスチェーンで `mPM` を特定し、`ActivityThread.sPackageManager` を確認します。
- **`B8A` クラスローダーチェーン・リフレクション呼出スタック整合性（`classloader_stack_audit`）**：クラスローダー階層と呼出スタック中の外部モジュールを監査します。
- **`B9` グローバル SELinux ポリシー型・越権ルール監査（`sepolicy_neverallow_audit`）**：隔離 Zygote で `selinuxfs` を動的解析し、非純正の専用ファイル型と CTS `neverallow` 違反エッジ（`system_server:self execmem`、`system_server → apk_data_file execute`、`zygote:sys_chroot + nsfs`；純正 `zygote:self execmem` は除外）を検出します。
- **`B10` 制御フロー整合性シャドウページ残影ゼロ検証（`cfi_shadow_integrity`）**：`mincore()` で常駐 `[anon:cfi shadow]` ページのみ走査し、どの読込済オブジェクトにも対応しない恒久的な `0x0001` 残影を捕捉します。
- **`B11` コンパイラデーモン抽象ソケット・コンパイルパラメータ異常（`dex2oat_socket_audit`）**：`dex2oat` の `stat()` から抽象ソケット名を導出し、`EACCES` と `ECONNREFUSED` の差で異常なリスナーを判定。SELinux が `stat` を禁止する場合は降格します。
- **`B12` シグナルハンドラ帰属・代替シグナルスタック閉ループ（`sigaction_ownership`）**：5 種の致命シグナルハンドラと `sigaltstack` を読み取り専用で照会し、`XPACLRI` で PAC を除去後、登録済 `.so` の `PF_X` 内にあることを確認します。
- **`B13` 隔離視点のプロファイル鏡像・稼働プロセス整合性（`isolated_profile_cgroup`）**：`uid_<U>/cgroup.events` の `"populated 1"` を読み取り（アンインストール残骸で誤導される `st_nlink` は不使用）、`getpriority` が `-ESRCH` の UID は 5ms 後に再確認し、`prioVisibleOther > 0` を条件として選択的隠蔽と全体遮断を厳密に区別。`/data/misc/profiles/{cur,ref}` と `/data/user{,_de}` も比較します。読取権限なし／Android 18 では降格。
- **`B14` ユーザー優先度照会の閾値越え応答ステップ異常（`prio_threshold_step`、Tier 2）**：ゼロ `malloc` 子プロセスを `CPU 0` に固定し、64 回の遅延校正と 1.5 秒上限の下で、存在しない 5 UID に対し 3 ラウンド 4 対の対称 ABBA 計測を行います。
- **`B15` プロセス初期 I/O 会計・チャネル自己検査（`early_io_accounting`、Tier 2）**：`instantiateClassLoader()` で `task_io_accounting` を採取（Release では一時的に `PR_SET_DUMPABLE` を切替え即復元）し、純 `ioctl` ゼロ増分自己校正、`signal->ioac` 保存則、名前長が等しいプロセス間のバイナリ短書込密度（平均 `<= 28` バイト／回、2/2 回コールドスタート確認）を組み合わせます。
- **`B16` インストールセッション存在性・サイドロード記録閉ループ監査（`pkg_installer_oracle`）**：権限不要の `PackageInstaller` `MODE_INHERIT_EXISTING` 10 バイト無効ペイロード検証ショートサーキット（3 点自己校正、単一受信器 3 並列・4.0 秒上限、近傍再確認およびシステムアンカー校正による `A11` 連携、ポップアップなし）、準拠 `<queries>` ディープリンク・APK 構造マルチシグナル監査（改名／再パッケージ検出、誤検知ゼロ）および Oplus / ColorOS の `Settings.Secure.debug_package` サイドロード記録（コミュニティ Issue `#2` に謝意）を併用します。
- **`B17` アプリ可視性タイミング・ストレージメタデータ統合監査（`pkg_visibility_correlator`、コミュニティ Issue `#3` に謝意）**：`PropertyInvalidatedCache` を回避する非キャッシュ公開 API `getPackageUid` / `getNameForUid` を用い（`B8`/`B16` 完了後に実行して PMS 競合を回避）、1A 標的パッケージの MAD 自己校正＋2×40 対 ABBA 検証、1B 最大 96 稼働 UID の単峰右尾外れ値検出（純正 `AppsFilter` 誤検知回避）、`/data/app` VFS 下限検証および自己校正外部ストレージ `Android/{data,obb}` 検査を統合します（同一パッケージの二経路一致時は Tier 1 に昇格）。
- **`B18` クロスサービス可視性・システム設定台帳監査（`cross_service_pkg_oracle`、コミュニティ Issue `#5`・AppVis 着想に謝意）**：無権限・非 Hidden API 回避の 5 チャネル自己校正監査を統合します。Android 15+ 公開 SDK `LauncherApps#getAppMarketActivityIntent` の 3 点シングルトン校正（粗雑な `null` 返却フック検出含む）、陽性対照を `android` に是正した AOSP DPMS 差分、`QUERY_ALL_PACKAGES` ゲートで純正誤検知を防ぐ `DeviceIdle` 検証、ブランドゲート OEM 読み取り専用サービス（PLK110 実機で `OplusActivityManager#isProcessRunning`・`ISecurityPermissionService` が HMA 隠蔽 5/5 検出＋`A11` 連携を実証、Xiaomi／Samsung／Vivo 公開権限 DB／Honor 対応）、および 41 項目のマルチ OEM 設定・ネイティブプロパティ台帳（`B16`/`B17` 相関時は Tier 1 へ昇格）で構成されます。

### 領域 C：マウントトポロジとファイルシステム（9 項目）

- **`C1` RO パーティションのメタデータ属性・合成ノード異常（`vfs_ro_metadata`）**：EROFS で `(stx_attributes_mask & 0x100874) == 0x14`・`IMMUTABLE`・`BTIME` なし・偽装不可の `st_ctim` を確認。`statfs()` の物理上限で `[0xC0000000, 0xFFFFFF00)` の合成 inode を識別し、`llistxattr == 0` なのに `security.selinux` を持つ仮想ディレクトリを捕捉します。
- **`C2` 隔離子プロセスの RO マッピング・書込権限異常（`vfs_ro_mmap_w_ok`）**：`faccessat(W_OK)` は `-EROFS` 必須（リダイレクト時は `-EACCES`）。マッピング後の `(dev, ino, path)`・`mincore`・`fstatfs`・`security.selinux` を照合します。
- **`C3` RO ディレクトリの物理レイアウト・実パス異常（`vfs_ro_dirent`）**：`d_off` 上限とカーソル署名、ASCII 辞書順、`st_nlink == 2 + サブディレクトリ数`（RO EXT4 含む）、`d_ino == stx_ino` を検証。**ディレクトリバイト台帳**（`I1` 終端オフセット `== st_size`、`I2` Linux 6.0+ 毎エントリ `+12` と 4.19 バックポート／5.4–5.19 ブロック粒度の二重セマンティクスおよび端末内方言整合性検証、`I3` 末尾ブロック `12 × n + Σlen(name)` 閉合）はサイズ・リンク数の偽装にも耐えます。`getdents64` に現れたのに `statx` が `-ENOENT` ならルックアップ経路の隠蔽です。`soterAppDirAnom` を `A11` に提供します。
- **`C4` クロスマウント名前変更境界・一時スケルトンディレクトリ異常（`vfs_rename_boundary`）**：`renameat2 (276)` は同一マウントで常に `-EROFS`、隠しサブマウントでは `-EXDEV`。`tmpfs` スケルトンも確認します。
- **`C5` マウントトポロジ・マウント ID 欠番・オーバーレイ異常（`vfs_mount_topology`）**：4 条件のベンダー RO オーバーレイホワイトリスト、`STATX_MNT_ID` / `STATX_MNT_ID_UNIQUE` による後発マウント検出、`mountstats` は `ENOENT` のみ警告。システム `app` / SOTER パスの遮蔽マウントを記録し（`soterMountAnom`）、`mnt_id` 欠番はベンダーオーバーレイと連続する `master:<N>` 伝播グループを除外した上で純粋なテレメトリ（`holes` / `idaGapsSkipped` / `holeSample`）として保持し、単独では警告しません。
- **`C6` グローバル異常マウント残骸・プリロードページ内容異常（`vfs_global_residue`）**：非標準 `debugfs`、`/proc` と `/sys` の `tmpfs` 遮蔽、Zygote マップのデバイス分裂および遅延アンマウントで `mountinfo` から消えた孤立デバイス、`loop` 差集合、最大 32 個のゼロダーティ Zygote マップ先頭 4KB とディスク `pread64` の比較。
- **`C7` FD マウント ID とファイルシステムメタデータ整合性（`vfs_fdinfo_consistency`）**：`/proc/self/fdinfo/<fd>` の `mnt_id` / `ino` と `statfs("/proc/self/fd/<fd>")`・`statx` を三方照合します。
- **`C8` RO ディレクトリ位置決めの冪等性・カーソル列異常（`vfs_dir_lseek`）**：連続 `lseek(SEEK_END)` は冪等、新規オープンの `lseek(12)` は `-EINVAL` にならず、`d_off` は線形 `1, 2, 3, 4` にならないはずです。呼出元が「偽装ビュー」スコープでも露呈します。
- **`C9` ファイルイベント監視の実デバイス番号・ハンドル異常（`vfs_inotify_fdinfo`）**：`inotify` fdinfo の `sdev` / `ino` / `fhandle-bytes` が `statx` とスーパーブロック基準に一致し、合成 inode や `-EOPNOTSUPP` がないことを確認します。

### 領域 D：カーネル基盤とセキュリティポリシー（8 項目）

- **`D1` 隔離 Zygote のセキュリティポリシー・ステータスページ整合性（`appzygote_selinux_status`）**：`avd.seqno == status.policyload`（`>= 4` 対 `0` のサイレントホットリロード乖離含む）、`enforce` 整合、`SELINUX_MAGIC`、`st_size == 0`、`pread64(off=4)`、範囲外 `mmap` の `-EIO`、`mmap(RW)` / `mprotect(RW)` の拒否、`VmFlags` に加え、補助 `selinuxfs` エンドポイントの対照検証および `sidtab` / `NETLINK_SELINUX` テレメトリを記録します。
- **`D2` マルチプロセス RO マウント・ディレクトリ視野差分異常（`tri_process_view_diff`）**：メイン・隔離 Zygote・隔離プロセスで RO マウントハッシュ、7 ディレクトリ（`/system_ext/app`・`/product/app` 含む）と 10 ホットスポットファイル（2 箇所の `SoterService.apk` 含む）の指紋を比較し（`-EACCES` 厳格除外）、`soterScopeSplit` を出力します。
- **`D2S` セキュリティ強制モード・ポリシーインターフェースアクセス異常（`selinux_enforcing_audit`）**：DAC 上は全員読取可の `/sys/fs/selinux/{enforce,status,policyvers}` を `openat(O_RDONLY)` で探査し、開ければ Permissive モードです。
- **`D3` システムプロパティ共有メモリ領域・RO プロパティ改ざん（`prop_area_integrity`）**：`property_info` とディスク `*_property_contexts` の差分、不変 `ro.*` 12 項目の書込回数、`user` ビルドの `ro.force.debuggable=1`、置換された `/dev/__properties__/*` マップ、RTC 校正済み `properties_serial` の相対 `ctime` 遅延、150+ `prop_area` の削除墓標と物理割当の単調性。
- **`D4` プロセス入口アンカー・カーネルバージョン・チップ ID 整合性（`kernel_entry_anchor`）**：`AT_ENTRY` の 3 ソース一致、`[vdso]` バージョンと `uname()`、コア固定での `MIDR_EL1`。
- **`D1A` カーネルシステムコール ABI 優先順位・ガードページ検証（`kernel_abi_guard`）**：`PROT_NONE` ガードページと `execveat (281)` で「パス取得が先、フラグ検証が後」の順序を確認し、`__NR_reboot` が許可される場合は非同期シグナル安全な子プロセスで異常 FD 注入も検証します。
- **`D5` 負長 truncate システムコール境界挙動異常（`abi_truncate_boundary`）**：AArch64 カーネル限定（他 ABI では「利用不可」に降格）。`__NR_truncate (45)` は純正では `user_path()` 前に `-EINVAL` を返します。カーネル `< 6.7`（Tier 1）/ `>= 6.7`（Tier 2）の 2 モードで非同期シグナル安全な子プロセスから追加ページアクセスを検出します（ゼロ `malloc`）。
- **`D6` ポリシーノード時刻断層・サービスソフトリブート世代（`policy_timestamp_chronometer`）**：`/sys/fs/selinux/enforce` の更新時刻と他のポリシーノード・起動時刻の断層（Tier 1）、`init.svc.zygote` / `surfaceflinger` / `sys.boot_completed` と `crashrecovery.rescue_boot_count=0` を組み合わせた `statsd` / `tombstoned` 対照のソフトリブート世代比較（Tier 2）。

---

## 3. 意図的に除外した不安定・到達不能手法

- `openat2 (#437)`・`statmount (#457)`・`listmount (#458)`・`lsm_set_self_attr (#460)`・`add_key` / `keyctl`・`name_to_handle_at`（`Seccomp=2` により `SIGSYS`）；
- 通常アプリからの `/sys/fs/selinux/status`・`/proc/version`・`/proc/keys`・`/proc/modules`・`/proc/net/unix`・`/data/adb/*` 直読（SELinux `EACCES`）；
- 無指向のグローバル時間側チャネル、`uname` の `-ab` 強制、単点 `st_blocks == 0`、単点 `first_api_level >= 34 && FACTORY`、脆弱なパッケージ名・パスのブラックリスト。
