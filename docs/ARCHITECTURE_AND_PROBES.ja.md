# Honeypot Detector v2.4 アーキテクチャ設計・ハニーポットプローブ原理・互換性詳解

[简体中文](ARCHITECTURE_AND_PROBES.md) · [English](ARCHITECTURE_AND_PROBES.en.md) · [繁體中文](ARCHITECTURE_AND_PROBES.zh-TW.md) · **日本語**

> **免責事項**：本プロジェクトおよび全設計ドキュメント・実装は **Gemini Neon** によって生成されており、**セキュリティ研究および学習目的のみを意図しています。正式な検知能力を代表するものではありません**。

---

## 1. 自己汚染分析と 6 フェーズ実行パイプライン

非 Root `untrusted_app` サンドボックス内で複数プローブを無秩序に実行すると、深刻な**自己汚染（Self-Pollution）**が発生します：
1. 先に `fork()` やディスク `.so` への `mmap(PROT_READ)` を行うと、親プロセスのページテーブル・`smaps` CoW カウンタ・VMA 配置が変化し、後続の `B1`/`B4` メモリ監査を汚染します；
2. メインプロセスで `dlopen()` を呼ぶと `solist`・`[anon:linker_alloc]` 空きリスト・ダーティページが恒久変化し、UI プロセスの Compose/Skia/Vulkan も Linker スロットを事前消費します；
3. 自 UID に対する `setpriority(PRIO_USER, my_uid, +10)` は権限不要で優先度を恒久低下させます（代わりに `-20` を渡すことで `find_user()` 通過後に `-EACCES` を得てゼロ副作用観測を実現）；
4. 並列 `Signature.initSign()` スロット負荷試験を通常の KeyMint 証明より先に実行すると、セキュアエレメントの LRU 追い出しを引き起こします。

そのため `v2.4.8` では [hb_engine.c](../native-core/src/hb_engine.c)・[hb_snapshot.c](../native-core/src/hb_snapshot.c)・[HoneypotViewModel.kt](../app/src/main/java/com/scdetector/app/HoneypotViewModel.kt) にて以下のトポロジ順序を厳格適用し、Phase 0–1 凍結後に独立エンジンを並列ファンアウト実行します：

| フェーズ | モード | 実行内容と隔離機構 | 消費プローブ |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 集約 | ARM64 raw `svc #0` のみ使用し、最初に `smaps`・`maps`・`auxv`・`mountinfo`/`mounts`/`mountstats`・`/proc/self/fd`・`dl_iterate_phdr`・`/dev/__properties__/property_info` を凍結 | `B1`, `B3`, `B4`, `B5(GOT/Env)`, `B10`, `B12`, `C6+`, `D3+`, `D6` |
| **Phase 0b** | 集約 | Phase 0a 凍結後にコア ELF を `mmap(PROT_READ)` して `.text`（上限 32MB・`libart.so` 全体網羅）を比較し即座に `munmap` | `B5+(.text)` |
| **Phase 1** | 集約 | RO パーティション有界走査（`getdents64` + `statx` + `statfs` + `O_PATH` `readlink`/`fdinfo`/`statfs` + `lgetxattr`/`llistxattr` + 非制限 13 ホットスポットファイル／ディレクトリ + ディレクトリ `lseek`） | `C1+`, `C3+`, `C5`, `C7`, `C8` |
| **Phase 2** | 集約 | 標準 KeyMint マトリクス（CRL/VINTF キャッシュ化・不要鍵生成削減）と ART / PMS / Settings 読み取り専用監査 | `A1`, `A2`, `A3`, `A7`, `A8+`, `B7`, `B8+`, `B8A` |
| **Phase 3** | 分離 | 低〜中副作用プローブ：`A4`、`B11`、`C2`（ゼロ `malloc` `fork()`）、`C4`、`C9`（`inotify` `fdinfo`）、`B6`（`SECCOMP_RET_USER_NOTIF` ロックステップ含む）、`D2S` | `A4`, `B11`, `C2`, `C4`, `C9`, `B6`, `D2S` |
| **Phase 4** | 分離 | KeyMint は `A6 → A5 → A9+ → A10` の厳格直列；`D4`・`D1A`・`D5`（ゼロ `malloc`）・`B14`（`CPU 0` 固定 4 対 ABBA ゼロ `malloc`＋64 回校正 1.5s 上限）は独立使い捨て `fork()` 子プロセス | `A6`, `A5`, `A9+`, `A10`, `D4`, `D1A`, `D5`, `B14` |
| **Phase 5** | 分離 | クロスプロセス隔離（非メインスレッド IPC）：`A11`（生体認証ハードウェア鍵プロトコル）、`:probe_b2`（`B2`）、等長 46B 初期 `task_io_accounting`（`B15`）、および `AppZygote` + `IsolatedProcess`（`B9`/`B13`/`D1`/`D2+`） | `A11`, `B2`, `B9`, `B13`, `B15`, `D1`, `D2+` |

---

## 2. 4 大技術領域のプローブ原理解説

### 領域 A：TEE / KeyMint / Keystore2・生体認証ハードウェア鍵プロトコル（`A1–A11`）

- **`A1`（`PURPOSE_ATTEST_KEY` 二重エンジン整合性・クロスレベル隔離）**：同一 TEE 内の通常鍵 `K_norm` と `setAttestKeyAlias("K_attest")` 署名鍵 `K_child` の検証・`BasicConstraints(cA=true)`（MediaTek KeyMint 3.0 テンプレート例外対応）・バージョン・`RootOfTrust`・`Tag 724`・`Tag 701` を比較し、混合用途と TEE→StrongBox クロスレベル署名の拒否を確認。
- **`A2`（証明書チェーン暗号・RFC 5280 `AKI↔SKI`・4 次元 StrongBox・クロスアルゴリズム）**：2016–2026 Google 公式ルート（PQC CA1 含む）を固定し、非 GMS Huawei CBG Root と Xiaomi `-74` を適切に除外；全階層の `AKI↔SKI` 連鎖、4 次元 StrongBox 宣言照合＋非証明 StrongBox 生存確認、長期 Factory EC 中間証による RSA 署名禁止を検証。
- **`A3`（正規 DER・`Tag 709/724`・`Tag 710–717`・ヘッドレス Vulkan 物理 GPU）**：独自 ASN.1 DER パーサでタグ昇順・最短長エンコードを監査し、`setDevicePropertiesAttestationIncluded(true)` のサイレント剥離検出および `libvulkan.so` 物理 GPU `vendorID` との整合性を確認。
- **`A4`（Native `libbinder_ndk` `IKeystoreService` Stable AIDL 監査）**：`getInterfaceVersion (0x00ffffff)` と `getInterfaceHash (0x00fffffe)` によりサービスおよび TEE/StrongBox ハンドルの同源性とシングルトン性を検証。
- **`A5` / `A6`（KeyMint 境界・StrongBox 制約）**：`A6` で `0/128/129/512/4096B` チャレンジ境界・`setMaxUsageCount(1)`・`RSA-OAEP`/`X25519`/`Ed25519`/`ORIGIN_IMPORTED` を確認し、`A5` で StrongBox 禁止アルゴリズムと 8 並列 LRU スロット追い出しを検証。
- **`A7`（`RootOfTrust`・同パーティション SPL・時間因果律・永続センチネル `K_sentinel`）**：パーティション内 SPL 整合、証明書 SPL が `max(ro.build.date.utc, ro.vendor.build.date.utc)` より 90 日超先行する時間因果律異常（Tier 2）、OMK `service.sh` 固有の `sys.usb.adb.disabled == " "`（`0x20`、Tier 1）、および永続鍵 `hb_sentinel_v2` の不変性を検証。
- **`A8+` / `A9+` / `A10` / `A11`**：`A8+` は API 36+ `KeyStoreManager` DER `Modules` と `/apex/apex-info-list.xml` の閉ループを追加；`A9+` は合成ハンドル・異源例外・`TAG_EARLY_BOOT_ONLY` `createOperation(-73)`・無 TA Binder RTT 正規化を搭載（LineageOS の `AParcel_readString` `out==NULL` クラッシュも修正）；**`A10`** はネイティブ `getKeyEntry()` 証明書↔TEE 特徴照合（`H1`/`H1b`）＋CTS `SecureKeyWrapper`（`H3a`）＋`maxUsage=1` 差分（`H4a`）；**`A11`** は公式 `Tencent/soter`（`:soter-core`、`CertSoterCore`/`BeforeTreble`/`Treble` `S9`）オフライン統合＋純 BigInteger RSASSA-PSS 検証（`S1–S11`：Trustonic Kinibi ゼロ番兵 `fid='0'` 免除、`S8` ハードウェア TA 生存判定、`S10` HAL 再起動監査、`S11` 凍結/ディスク APK 検査、さらに **`C3`/`C5`/`D2` 連携による経路隠蔽＋PMS 隠蔽偽装の貫通**を搭載し非対応端末では 0% 誤検知の `UNAVAILABLE` へ安全降格）。

### 領域 B：ランタイム・プロセスメモリ・システムサービス（`B1–B15`）

- **`B1`–`B5`**：コア 6 ELF の `r-xp`/`PT_GNU_RELRO` ゼロダーティ＋ARMv9 BTI＋**ZN-4 シャドウバックアップ VMA**、`:probe_b2` LIFO、`[anon:atexit handlers]` 再圧縮代数、VMA↔Linker 閉ループ＋**ZN-3/ZN-5**＋**LSP-A2 `mlock` トランポリン／4 ページダーティ `---p` 罠 VMA**、`.text` バイト比較・全 256 ELF GOT・密封 `memfd`・`SO_PEERCRED uid==0`。
- **`B6`–`B8`**：非降格 `setpriority(-20)`＋**新規ゼロノイズ `SECCOMP_RET_USER_NOTIF` `voluntary_ctxt_switches` 1:1 ロックステップ（`32/32` vs `0/0`）**＋生存アンカー UID、`Settings↔adbd`（API 37+ 秘匿対応）と `InstallSourceInfo`、PMS 単調性・WebView 逆引き・ART `Modifier.isNative`・**LSP-A1 `Resources()` コンストラクタ `PROTECTED` 変異**。
- **`B9`（`ZN-1` + `LSP-B2`）**：`AppZygote` 動的 `selinuxfs` で `unshare_lock_file`・`lsposed_file`・CTS `neverallow` 違反エッジを検出（AOSP 純正 `zygote:self execmem` は除外）。
- **`B10`（`ZN-2`）**：`mincore()` で常駐 `[anon:cfi shadow]` ページのみ走査し、自己アンロード後も残存する孤立 `0x0001` 顆粒を検出。
- **`B11`（`LSP-B1` + `LSP-B3`）**：`@lsp_dex2oat<stat_hex>` 抽象ソケットの `EACCES` vs `ECONNREFUSED` 差を検出（SELinux 制限環境では `UNAVAILABLE` へ安全降格）。
- **`B12`（シグナルハンドラ帰属 & `sigaltstack` 監査、10 µs）**・**`B5+`/`B8+`/`B8A`**：5 種の致命シグナルハンドラが登録済 `.so` `PF_X` 内にあることを検証（GPU/WebView 非干渉）；`B5+` は 32MB `.text`＋`GLOB_DAT`＋`dladdr` 入口照合；`B8+`/`B8A` はクロスサービス可視性と OEM `PackageManager` 親クラス走査を追加。
- **`B13`（Tosya 決定論的二重オラクル — `TSY-T1` + `TSY-T2`）**：アプリ削除・終了後の空 `pid_*` 残留ディレクトリで誤検知する `lstat`/`st_nlink >= 3` を廃止し、`uid_<U>/cgroup.events` の `"populated 1"` を厳格読取（自 UID アンカー校正＋5ms 2 パス確認、`read` 権限なし／Android 18 では `UNAVAILABLE` へ安全降格）、さらに `prioVisibleOther > 0` により一括 `fgetpriority`（`B6` 担当）と完全分離；`IsolatedProcess` の ART Profile 比較（`curTmpfs` ガード付）を併用。
- **`B14`（ユーザー優先度境界ステップ異常 — Tier 2）**：Phase 4 使い捨てゼロ `malloc` `fork()` 子プロセスを `CPU 0` 固定し、`otherAppVisible >= 2` 確認に加えて **64 回遅延事前校正（`> 8 µs` 即時終了）と `1.5 s` ハード上限** を導入した上で不在（`-ESRCH`）UID 5 種に対する 3 ラウンド 4 対対称 ABBA 計測を実施。
- **`B15`（プロセス初期 I/O アカウンティングおよびチャネル監査 — Tier 2）**：`HbAppComponentFactory.instantiateClassLoader()` で `prctl(PR_SET_DUMPABLE, 1)` を一時解放・復元し、① 純 `ioctl` Binder ゼロ増分自己校正、② カーネル `signal->ioac` 終了済ゴーストスレッド保存則、③ 等長 `46/46` バイトプロセス名（`IoN` vs `IoI`）メインスレッド双方向バイナリ短書込密度（`dR>=5 && dW>=4 && dWriteBytes==0 && avgW<=28 B/w`、2/2 新規 PID コールドスタート確認）の 3 層で検証。

### 領域 C / D：VFS メタモジュール・Kasumi API 19・KernelSU 脱獄モード・カーネル基盤（`C1–C9`・`D1–D6`）

- **`C1+`–`C9`**：純 EROFS `statx`＋**`KSM-T2`/`KSM-T3`**（EROFS/EXT4 `[0xC0000000, 0xFFFFFF00)` 合成 `ino`・仮想ディレクトリ `llistxattr==0 && lgetxattr>0`・13 ホットスポットファイル／ディレクトリ走査）、`C3+`（**`V1` O(1) メモリ EROFS バイト会計 `I1/I2/I3`** と **`getdents64→statx(-ENOENT)` 分裂** 追加）、ゼロ `malloc` 子プロセス `mmap+W_OK`、`renameat2` `-EXDEV`、64bit `dev_t`・OEM RO Overlay ホワイトリスト、`STATX_MNT_ID_UNIQUE`、`C6+`（`KSM-T5` 常駐ゼロダーティ RO Zygote VMA 先頭 4KB ↔ ディスク `pread64`）、`C7` `O_PATH` `fdinfo` 三方オラクル、`C8`（ディレクトリ `lseek(SEEK_END/12)`＋線形 `d_off`）および `C9`（`inotify` `fdinfo` `sdev`/`ino`/`fhandle-bytes`）を搭載。
- **`D1`–`D5`**：`AppZygote` `selinuxfs` 5 次元 `status` ABI・**`D2+`**（3 プロセスマウントハッシュ閉ループ＋**`KSM-T6`** 7 RO ディレクトリ＋10 ホットスポットファイル（`/system_ext/app`・`/product/app`・両パーティション `SoterService.apk` 含む）の 3 プロセス視野差分、`-EACCES` 厳格除外・`A11` 連携）、**`D3+` 後発全量 150+ `prop_area` 空リーフ墓標＋物理オフセット単調性**、`AT_ENTRY`・`[vdso]`・`MIDR_EL1`、ガードページ＋`execveat(281)`、ゼロ `malloc` APatch `__NR_truncate(45)`。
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
