<div align="center">

# 🍯 Honeypot Detector (`v2.4.8`)

**面向 Android 13–18 无 Root 沙盒的确定性蜜罐探针与系统完整性研究框架**

**简体中文** · [English](README.en.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md)

[![Android](https://img.shields.io/badge/Android-13%E2%80%9318%20(API%2033%E2%80%9338)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Architecture](https://img.shields.io/badge/Arch-ARM64--v8a-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Sandbox](https://img.shields.io/badge/Sandbox-Non--Root%20%C2%B7%20Seccomp%3D2-0B57D0?style=flat-square)](#一整体架构与零污染流水线)
[![UI](https://img.shields.io/badge/UI-Material%203%20Expressive%20%C2%B7%20EN%2FZH%20%C2%B7%20DayNight-D97706?style=flat-square)](#三客户端体验与结构化分析报告)
[![Probes](https://img.shields.io/badge/Probes-52%20Honeypot%20Invariants-126B56?style=flat-square)](#二4-大技术域与-52-项探针全景矩阵)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)
[![Attribution](https://img.shields.io/badge/Generated%20by-Gemini%20Neon%20(Research%20Only)-8B5CF6?style=flat-square)](#重要免责与来源声明)

</div>

---

## 重要免责与来源声明

> **本项目代码、架构设计与技术文档均由 Gemini Neon 生成，仅供 Android 系统安全机制、底层完整性校验原理与跨厂商兼容性工程研究学习参考，不代表任何正式、商业或生产级别的检测能力，亦不构成对任何设备、系统或应用运行环境的安全背书。** 请勿将本项目直接用于生产风控、合规认证或任何违反当地法律法规与平台协议的用途。

---

## 项目亮点

- **零特权沙盒边界**：严格运行在普通 `u:r:untrusted_app_*`（`Seccomp=2`、零 Root、探针全程离线零联网、零特殊权限；`INTERNET` 仅用于设置页手动拉取 `update.json` 检查更新，并强制 HTTPS + GitHub 域名白名单 + 64KB 上限），配合 Android 12+ `dataExtractionRules` 阻止哨兵锚点跨机迁移，全面兼容 4KB / 16KB 页大小与 ARMv8–v9（PAC/TBI/MTE/BTI）。
- **确定性蜜罐不变量（52 项全取证探针 · 词条中性化）**：彻底摒弃脆弱包名/路径黑名单与高噪声全局计时微基准，覆盖 **硬件证明与密钥链（含 `A10` 密钥特征闭环与包装导入差分、`A11` 官方 `Tencent/soter` SDK 融合生物认证硬件密钥协议 `S1–S11` 及跨 `C3`/`C5`/`D2` 联合反隐藏闭环）**、**运行时、进程空间与系统服务（含 `B6` `SECCOMP_RET_USER_NOTIF` 主动切换锁步、`B14` 自适应超时保护与 `B15` 极早 `task_io_accounting` 自检）**、**挂载拓扑与文件系统（含 `C3` EROFS 字节记账 `V1`、EROFS/EXT4 `st_nlink` 与 `getdents64→statx(-ENOENT)` 裂脑）**、以及 **内核底座与安全策略** 4 大技术域，全部 52 项探针标题与展开标识统一采用中性异常描述，每项均输出完整 `rawEvidence` JSON。
- **离线证书链与硬件密钥协议深度校验**：内置 2016–2026 Google 官方硬件根（含 PQC CA1）与 **1,822 条 Google 官方 CRL 离线快照**（进程级缓存），支持零依赖 RFC 8949 CBOR 解码 RKP `ProvisioningInfo (OID .30)`、Android 16/17 API 36+ `KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH)` DER `Modules` 与 `/apex/apex-info-list.xml` 版本闭环、`A9+` `TAG_EARLY_BOOT_ONLY` `createOperation(-73)`、`A10` 原生 `getKeyEntry` + `SecureKeyWrapper` 差分、`A11` 官方 `:soter-core` + 纯大数 RSASSA-PSS 生物认证硬件密钥协议与 TA/ATTK 存活性闭环（兼容 Trustonic Kinibi 零哨兵回执并击穿内核路径屏蔽 + PMS 隐藏伪装不支持），以及 **`NATIVE_GREEN` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)`** 六态工程判别。
- **现代 Material 3 Expressive 客户端**：采用 `HoneypotViewModel + StateFlow` 状态托管与多引擎并发提速、全新蜜罐矢量自适应图标（含 Android 13–18 Material You 单色主题图标）、紧凑折叠卡片 + 展开全量原始取证、自动跟随系统中英双语（支持 Android 13+ 应用专属语言入口与 52 项探针全双语）、三档深浅色切换与动态取色开关、设置页手动 `update.json` 更新检查（支持完整 SHA-256 复制），以及异步 **`FileProvider` 结构化 `.md` 分析报告一键导出**。

---

## 一、整体架构与零污染流水线

为避免探针之间互相扰动进程页表、`smaps` CoW 脏页、Bionic Linker 堆、`atexit` 回调表或硬件 KeyMint 操作槽位，`v2.4.8` 采用 **6 阶段「归拢式静态快照 + 分段式隔离挑衅」流水线（Phase 0 → Phase 5）**，并在 Phase 0–1 原生快照完成后通过 `HoneypotViewModel` 并发扇出独立引擎（`KeyAttestation` / `SoterProtocol` / `ZygiskArt` / `HmaRemote` / `:probe_b2` / `AppZygote+Isolated` / `EarlyIo`）大幅缩短全量探测耗时：

```mermaid
flowchart TD
    P0["Phase 0 归拢式·零污染只读快照<br/>raw svc #0 冻结 smaps(含 Locked/VmFlags)/maps/auxv/mountinfo/fd/dl_iterate_phdr/property_info<br/>消费 B1(RELRO影子备份)/B3(atexit)/B4(ZN-3+LSP-A2)/B10(CFI Shadow)/B12(sigaction归属)/C6+(Zygote零脏页↔disk pread64)/D3+(全量prop_area)/D6(J6/J7)<br/>随后 0b 执行 32MB 核心库磁盘 .text 逐字节校验与全量 GOT/GLOB_DAT 审计"]
    P1["Phase 1 归拢式·只读系统分区有界 VFS 遍历<br/>单次 getdents64 + statx(ALL|MNT_ID|MNT_ID_UNIQUE) + 热点文件/目录白名单 + statfs + O_PATH fdinfo/statfs<br/>消费 C1+(EROFS+合成inode+虚目录xattr)/C3+(V1 EROFS字节记账+dirent→statx -ENOENT)/C5/C7/C8(目录lseek+d_off)"]
    P2["Phase 2 归拢式·KeyMint 矩阵 & RKP/CRL & ART/PMS 只读审计<br/>消费 A1/A2(全链验签+StrongBox活体)/A3(KeyInfo+Tag701/705)/A7(双向+跨安全级RoT+哨兵验签)/A8+(RKP CBOR+1822 CRL+API36 DER Modules)<br/>及 B7(nativeGetSystemProperty↔adbd)/B8+(跨服务可见性)/B8A(OEM PackageManager父类链+LSP-A1)"]
    P3["Phase 3 分段式·中低副作用单点校验<br/>A4(Native libbinder_ndk AIDL) | B11(@lsp_dex2oat 抽象 Socket 预言机) | C2(fork 零malloc mmap+W_OK)<br/>C4(renameat2) | C9(inotify fdinfo sdev/ino/fhandle) | B6(setpriority -20 + SECCOMP_RET_USER_NOTIF 主动切换锁步) | D2S(selinuxfs MAC 旁路蜜罐)"]
    P4["Phase 4 分段式·高副作用强隔离<br/>A6(0/128/129B+maxUsage=1+X25519+ORIGIN_IMPORTED) -> A5(StrongBox禁区) -> A9+(合成句柄/异常链/EARLY_BOOT_ONLY) -> A10(getKeyEntry特征闭环+WrappedKey差分)<br/>D4(MIDR_EL1)/D1A(哨兵页+execveat)/D5(__NR_truncate 零malloc)/B14(ABBA阶跃+延迟标定1.5s硬封顶) 各自独立 fork() 子进程"]
    P5["Phase 5 分段式·跨进程隔离对照（与 Phase 2–4 异步并行，非主线程 IPC）<br/>A11 生物认证硬件密钥协议(官方:soter-core+S1–S11+C3/C5/D2联合反隐藏) | B2 (:probe_b2) dlopen LIFO | B13 Profile↔Data + cgroup.events populated=1 | B15 等长进程名(46B)极早 task_io_accounting<br/>B9/D1/D2+ AppZygote 动态 SEPolicy + 5维 status ABI + 三进程(10xxx↔90xxx↔99xxx)挂载与RO目录/文件哈希闭环(含/system_ext/app)"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5
```

---

## 二、4 大技术域与 52 项探针全景矩阵

> 完整逐项原理、内核源码依据、逆向分析实证与降级边界详见：[docs/ARCHITECTURE_AND_PROBES.md](docs/ARCHITECTURE_AND_PROBES.md)。

### 域 A：TEE / KeyMint / Keystore2 证书链与硬件密钥协议（`A1–A11`，14 项探针）

| 编号 | 探针 ID | 阶段 | 核心不变量与蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **A1** | `att_attest_key_split` | P2 | `PURPOSE_ATTEST_KEY` 同 TEE 双引擎一致（`K_norm` vs `K_child` `RootOfTrust`/`Tag 724`/`Tag 701`）、混合用途与跨级签发负向校验（兼容天玑 KeyMint 3.0 X.509 模板特异行为） |
| **A2** | `att_chain_root` / `att_multikey_matrix` | P2 | Google 2016–2026 官方硬件根（含 PQC CA1）锚定、逐级验签与 `AKI↔SKI`、Factory EC 签 RSA、四维 StrongBox 声明交叉 + 无证明 StrongBox 活体探测（精准区分国行未预置 RKP StrongBox 与损坏/软件降级） |
| **A3** | `att_der_structure` / `att_device_props_gpu` | P2 | 规范 ASN.1 DER 严格升序、`KeyInfo` 跨 API 核验、`Tag 701/705/709/724`、`Tag 710–717` 静默剥离检测与无头 Vulkan 物理 GPU `vendorID` 交叉 |
| **A4** | `att_binder_aidl` | P3 | `libbinder_ndk` 直连 `IKeystoreService/default` 与 TEE/StrongBox 句柄 Stable AIDL 元事务版本/SHA-1 哈希同源及单例一致 |
| **A5** | `att_strongbox_limits` | P4 | StrongBox 禁区算法（RSA-4096 / X25519 强拒，P-384 启发式）精简高速负向挑衅 |
| **A6** | `att_keymint_bounds` | P4 | `0B`/`128B`/`129B`（`teeKmVer>=100` 门控与短路优化）Challenge 边界、`setMaxUsageCount(1)`、`X25519` KeyUsage 与 `ORIGIN_IMPORTED` 导入边界 |
| **A7** | `att_rot_vbmeta` / `att_sentinel_immutability` | P2 | `RootOfTrust` `vbk==vbh` 碰撞与香农熵、原生 `nativeGetSystemProperty` 双向 `ro.boot.*` 矛盾、TEE↔StrongBox/EC↔RSA 跨密钥 `RootOfTrust` 对齐、多分区编译时间因果律、OMK `sys.usb.adb.disabled` 单空格残痕与持久化哨兵 `hb_sentinel_v2`（含替换检测与实时验签） |
| **A8** | `att_rkp_crl_egreen` | P2 | 零依赖 CBOR（严格 `Long` 边界+失败回滚）解码 RKP `ProvisioningInfo (OID .30)`、进程缓存 1,822 条 Google 官方 CRL（含 `f92009e853b6b045` 根/叶豁免）、离线 `local_rkp` 无 VINTF 交叉、**`A8+` API 36+ `KeyStoreManager MODULE_HASH` DER `Modules` 与 `/apex/apex-info-list.xml` 版本闭环**与 **6 态 `NATIVE_GREEN / eGreen / fOrange` 判别** |
| **A9** | `att_binder_lifecycle` | P4 | 直连 `libbinder_ndk` 蜜罐预言机：合成 `IKeystoreOperation` `abort()->finish()` 空异常体短路、`EX_SERVICE_SPECIFIC` 异源源码/格式指纹、`TAG_EARLY_BOOT_ONLY` `createOperation(-73)` 硬件状态机预言机、结合无 TA Binder RTT 基线归一化的 15×16B `AES-GCM update()` 延迟地板及高通 SoC 门控 17/35 阶梯槽位与 `MIN_SECONDS_BETWEEN_OPS` 差分 |
| **A10** | `att_char_wrap_diff` | P4 | **新增 · 密钥特征闭环与包装导入差分（Tier 1）**：直连原生 Keystore2 `getKeyEntry()` 对比证书扩展与硬件 TEE 特征矩阵（`H1`/`H1b`）、CTS 规范 `SecureKeyWrapper` `importWrappedKey` 差分（`H3a`）及 `setMaxUsageCount(1)` 直签与证明密钥差分（`H4a`） |
| **A11** | `biometric_key_protocol` | P5 | **升级 · 生物认证硬件密钥协议、官方 SDK 融合与联合反隐藏（Tier 1，`S1–S11`）**：离线集成官方 `Tencent/soter`（`:soter-core`，覆盖华为/荣耀 `CertSoterCore`、`BeforeTreble` 与 `Treble` `S9` 交叉校验），结合纯大数 RSASSA-PSS 验签（`S1`/`S1b` 离线伪造与中继特征）、协议级 6 分支未认证签名分类（`S2`，兼容 Trustonic Kinibi 零哨兵 `fid='0'`）、Parcel 边界预言机（`S3a`/`S3b`）、三端 `cpu_id` + 隔离 UID 一致性（`S4`）、UID/密钥链校验（`S5`/`S6`）、存活服务可见性闭环（`S7`）、硬件 TA/ATTK 存活性（`S8`）、底层 HAL 服务态与重启风暴审计（`S10a`/`S10b`）、解绑降级/冻结/磁盘 APK 审计（`S11a–S11d`），以及 **联合 `C3`/`C5`/`D2` 穿透内核路径屏蔽/遮蔽挂载 + PMS 隐藏伪装不支持**与 KeyMint↔SOTER 跨 TEE 信任根分裂校验 |

### 域 B：运行时、进程空间与系统服务（`B1–B15`，19 项探针）

| 编号 | 探针 ID | 阶段 | 核心不变量与蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **B1** | `zygisk_smaps` | P0 | 6 个核心 ELF `r-xp` 零脏页、`PT_GNU_RELRO` CoW、ARMv9 BTI 核验，以及 **ZN-4 全量 ELF `PT_GNU_RELRO` 匿名化 + 同 inode 孤立 `---p` 影子备份 VMA 对称探测** |
| **B2** | `zygisk_linker_lifo` | P5 | 短命无 UI 进程 `:probe_b2` 内先后 `dlopen` 两枚纯 C 16KB 空库，审计 `solist` `LinkerBlockAllocator` LIFO 回弹与纯净匿名可执行页 |
| **B3** | `zygisk_atexit` | P0 | `[anon:atexit handlers]` 24B 回调指针合法性（含 ARM64 TBI/PAC 剥离与 Clang LTO `_ZL7g_array.0..4` 重压实代数；直接覆盖 ZN 内置链接器 C++ 模块） |
| **B4** | `zygisk_anon_elf` | P0 | VMA↔`dl_iterate_phdr` 三向闭环、反伪装 ART JIT、隐身 `\x7fELF` / 3 段拓扑、**ZN-3 `[anon:zn_tls_alloc]` & 无名 `"LMA\x01"` 结构页**、**ZN-5 `"/jit-cache"` 幻影路径**、以及 **LSP-A2 未加载 `.so` `mlock` 跳板（穿透 WebView/GPU 降级）+ 4 页脏 `---p` 故障陷阱 VMA** |
| **B5** | `zygisk_elf_text` / `zygisk_elf_got` / `zygisk_env` | P0 | **`B5+`**：Phase 0b 核心库 `.text` 磁盘逐字节校验上限提升至 **32MB**（覆盖完整 `libart.so`）；全量 256 库 `R_AARCH64_JUMP_SLOT` + **`DT_RELA R_AARCH64_GLOB_DAT` (`STT_FUNC`)** + 关键包装符号 `dladdr` 函数入口精确绑定审计；进程 FD/线程与启发式密封 `memfd`/`SO_PEERCRED` 审计 |
| **B6** | `user_prio_consistency` / `live_anchor_prio` | P3 | 无降权 `setpriority(PRIO_USER, u, -20)` Profile 感知窗口（含瞬态 `lmkd` 单次复核）、**新增零噪声 `SECCOMP_RET_USER_NOTIF` `voluntary_ctxt_switches` 1:1 锁步不变量（`32× getpriority/setpriority` vs `32× getpid`，2/2 轮精确捕获阻塞式用户态拦截）**，以及零权限存活 `MediaProvider`/Launcher 锚点 UID |
| **B7** | `debug_settings_install_src` | P2 | `Settings.Global.ADB_ENABLED`（`call` vs `query`，**自动兼容 Android 17 / API 37+ 原生脱敏返回 `0`**）↔ 原生 `nativeGetSystemProperty("init.svc.adbd")` ↔ `USB_STATE` 跨层校验，以及只读系统包 `InstallSourceInfo` 签名闭环 |
| **B8 / B8A** | `hma_multiservice_matrix` / `zygisk_art_*` | P2 | **`B8+`** PMS 等价类、WebView/Launcher/MediaProvider/IME/A11y 跨服务可见性闭环；**`B8A`** 沿 OEM `PackageManager` 完整父类链审计 ART `Modifier.isNative`、`ActivityThread.sPackageManager` 代理、**LSP-A1 `Resources()`/`TypedArray(Resources)` 构造器 `PROTECTED` 突变**与 ClassLoader 审计 |
| **B9** | `zn_lsp_sepolicy_oracle` | P5 | **ZN-1 + LSP-B2**：`AppZygote` 动态读取 `selinuxfs` 校验专属类型 `unshare_lock_file` / `lsposed_file` 及违反 AOSP CTS `neverallow` 的全局越权边（`system_server:self execmem`、`system_server -> apk_data_file:file execute`、`zygote:sys_chroot + nsfs:{open,read}`；排除原厂 AOSP 为 ART JIT 允许的 `zygote:execmem`） |
| **B10** | `zygisk_cfi_shadow` | P0 | **ZN-2**：对 `[anon:cfi shadow]` 按动态页长 `mincore()` 安全复制扫描已驻留页（2048 DSO 上限 + 并发 `dlopen` 复核，零 RSS 膨胀），检出永久残留 `0x0001` (`kUncheckedShadow`) 颗粒（**100% 穿透 `builtin` + `anonymous` + `DLCLOSE` 完整自卸载**） |
| **B11** | `lsp_dex2oat_oracle` | P3 | **LSP-B1 + LSP-B3**：按实证算法从 `/apex/com.android.art/bin/dex2oat*` 派生 `@lsp_dex2oat<stat_hex>` 并利用内核 `unix_stream_connect()` 哈希查表先于 SELinux 鉴权的 `EACCES` vs `ECONNREFUSED` 差异（在 Android 16/17 `untrusted_app` SELinux 禁止 `stat(dex2oat_exec)` 时优雅降级为 `UNAVAILABLE`，CLI / 低版本可直连命中），辅以 `dalvik.vm.dex2oat-flags` 与 `W_OK` 降级检查 |
| **B12** | `zygisk_sigaction` | P0 | 只读查询 `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGTRAP`/`SIGABRT` 处理器与 `sigaltstack`，经 `XPACLRI` 剥离 PAC 后核验全部活跃处理器严格落于已注册文件映射 `.so` `PF_X` 内（免疫 GPU/WebView 干扰，击穿 LSPlant Trap Hook / Frida / 匿名异常流劫持） |
| **B13** | `tosya_kernel_hiding` | P5 | **Tosya 双联确定性预言机（`TSY-T1` + `TSY-T2`）**：`AppZygote` 严格读取 `uid_<U>/cgroup.events` `"populated 1"`（彻底弃用会在 App 卸载/退出后误报的 `lstat/st_nlink`，5ms 双轮复核，SELinux 无读权限或 Android 18 优雅降级 `UNAVAILABLE`），并以 `prioVisibleOther > 0` 门控隔离 `fgetpriority` 全局阻断；联合隔离进程 `/data/misc/profiles/{cur,ref}` ↔ `/data/user{,_de}` 目录裂脑（自动识别 `appDataIsolation` `tmpfs`） |
| **B14** | `prio_threshold_step` | P4 | **用户优先级查询跨阈值响应阶跃异常（Tier 2）**：一次性零 `malloc` `fork()` 子进程绑 `CPU 0`，先做 **64 次延迟标定（`> 8 µs/call` 快速退出）与 `1.5 s` 硬超时封顶**，再对 5 个验证不存在（`-ESRCH`）UID 执行 3 轮 4 对对称 ABBA 采样捕获 UID `10000` 边界选择性正向阶跃；前置 `otherAppVisible >= 2` 门控与正向符号校验，与 `B6` 彻底解耦 |
| **B15** | `early_io_accounting` | P5 | **新增 · 进程早期读写记账与通道自检（Tier 2）**：通过 `HbAppComponentFactory.instantiateClassLoader()` 抢占最早回调，配合 `prctl(PR_SET_DUMPABLE, 1)` 临时解锁 Release 包 `/proc/self/task/<pid>/io` 与精确等长 `46/46` 字节进程名（`IoN` vs `IoI`，均由主 Zygote 冷启），三层联合检测：① 纯 `ioctl` 原生 Binder 零增量自校准（0% OEM 耦合）；② 内核 `signal->ioac` 已退出幽灵线程守恒差；③ 双向二进制短写 IPC 密度（`dR>=5 && dW>=4 && dWriteBytes==0 && avgW<=28 B/w`，过滤 `>40 B/w` OEM `logd` 文本日志）+ `2/2` 轮全新 PID 冷启复核 |

### 域 C / D：VFS 元模块、Kasumi API 19、KernelSU 越狱模式与内核底座（`C1–C9` · `D1–D6`，19 项探针）

| 编号 | 探针 ID | 阶段 | 核心不变量与蜜罐原理 |
| :--- | :--- | :---: | :--- |
| **C1 / C3** | `vfs_ro_metadata` / `vfs_ro_dirent` | P1 | **`C1+/C3+`**：13 项非限流 RO 热点文件 + 高危 RO 目录定点核验（绕过 `subdirs[32]` 截断）、合成 `[0xC0000000, 0xFFFFFF00)` inode 物理上界（EROFS/EXT4）、虚目录 `listxattr==0 && security.selinux>0`、**新增 `C3 V1` 只读 EROFS 目录字节记账不变量（`I1` 终偏移==`st_size` / `I2` 块内 `+12` 步进与块首对齐 / `I3` 非对齐尾块字节闭合）与 `getdents64→statx(-ENOENT)` 只读裂脑**，以及 `d_off`/`0x686D`/`0x6E6D`/`0x1000..00`/ASCII 字典序/`st_nlink`/`d_ino`/`O_PATH d_path` |
| **C2 / C4** | `ksu_vfs_mmap_w_ok` / `ksu_renameat2_tmpfs` | P3 | 一次性 `fork()` 子进程内 `faccessat(W_OK)` + `mmap` 四维互证；`__NR_renameat2 (276)` 跨 `vfsmount` `-EXDEV` 预言机与 `tmpfs` 骨架目录审计 |
| **C5 / C6** | `ksu_mount_topo` / `ksu_global_residue` | P0–1 | 挂载矩阵（64 位 `dev_t major/minor` + 1024B `super_opts`）、四条件 OEM 只读 `overlay` 严格边界白名单、**J5 `STATX_MNT_ID_UNIQUE` 后置挂载倒置**、非标准 `debugfs`、`/proc`/`/sys` `tmpfs` 遮蔽、**`C6+` Zygote 零脏页 RO VMA 首 4KB ↔ 重开磁盘 `pread64` 内容比对（穿透 `SPOOF + maps_rules`）** 与 `/sys/fs/ext4/loop*` 差集 |
| **C7** | `ksu_fdinfo_oracle` | P1 | 复用 Phase 1 `O_PATH` FD，直读独立 `fs/proc/fd.c` 路径 `/proc/self/fdinfo/<pfd>` 的 `mnt_id`/`ino` 并联合 `statfs("/proc/self/fd/<pfd>")` `f_type`/`f_fsid` 与 `statx`/`mountinfo` 三方比对（覆盖 EROFS 与 EXT4） |
| **C8** | `kasumi_dir_lseek` | P1 | **新蜜罐（Kasumi `KSM-T1` 穿透 `SPOOF` 隔离）**：对 24 个只读系统父目录执行三联探测——① 连续 3 次 `lseek(0, SEEK_END)` 破 POSIX 幂等性（`1,2,3`）；② 新鲜 `dirfd` `lseek(12, SEEK_SET)==-EINVAL`；③ EROFS/EXT4 `getdents64` 线性 `+1` `d_off=[1,2,3,4]`（即使 App 被 KSU `umount`/APatch `exclude` 隔离进 `SPOOF` 域仍 100% 命中） |
| **C9** | `vfs_inotify_fdinfo` | P3 | **文件事件监控底层设备号与句柄异常**：按超级块自校准 `fhandle-bytes:` 基线后对非符号链接（`!S_ISLNK` + `IN_DONT_FOLLOW` + `O_PATH` OEM Overlay 排除）只读目标建 `inotify` watch 并读 `/proc/self/fdinfo/<ifd>`，捕获底层 `sdev:ino` 不一致、`fhandle-bytes:` 缺失、合成 `0xC0000000+` inode 与 `-EOPNOTSUPP` |
| **D1 / D2** | `ksu_appzygote_selinux` / `ksu_cross_process_diff` | P5 | **J2**：`AppZygote` `selinuxfs` `avd.seqno` 五维交叉、`enforce` 对齐、`fstatfs == SELINUX_MAGIC`、`st_size == 0`、`pread64(off=4)`、`mmap(RW) == EACCES`；**J4 + `D2+` (`KSM-T6`)**：主进程 `10xxx` ↔ `AppZygote 90xxx` ↔ `Isolated 99xxx` 三进程只读挂载哈希 + 7 个公共 RO 目录（含 `/system_ext/app`、`/product/app`）有序文件名哈希 + 10 个热点文件（含双分区 `SoterService.apk`）`statx`/`pread64` 内容哈希闭环（严格排除 `-EACCES`，并与 `A11` 联合反隐藏） |
| **D2S** | `ksu_selinux` | P3 | **J1**：修复 DAC 掩盖 MAC 缺陷，在 `untrusted_app` 中 `openat(O_RDONLY)` DAC 世界可读的 `/sys/fs/selinux/{enforce,status,policyvers}` 确定性捕获一切 Permissive 越狱态 |
| **D3** | `ksu_prop_integrity` | P0 | **`D3+`**：`/dev/__properties__/property_info` 域差集、不可变安全 `ro.*` `serial` 校验、**`__system_property_foreach()` 后全量重扫 150+ 个 `prop_area` 空叶墓碑（`resetprop --delete`）与叶子安全属性 bump-allocator 物理偏移单调性审计** |
| **D4 / D1A / D5** | `ksu_kernel_anchor` / `ksu_abi_oracle` / `ksu_apatch_truncate` | P4 | `AT_ENTRY` 三源一致、`[vdso]` `.note.Linux`（VMA 严格越界检查）、独立 `fork()` 子进程 `sched_setaffinity(0)` 绑核 `MRS MIDR_EL1`、动态 `g_pg * 2` 哨兵页 + `execveat(281)` 与 APatch `__NR_truncate (45)` 零 `malloc` 双模预言机 |
| **D6** | `ksu_jailbreak_chronometer` | P0 | **J6 + J7（穿透 KSU 3.3.1 `selinux_hide` 与 `soft_restart_fix`）**：raw `newfstatat` 检测 `/sys/fs/selinux/enforce` VFS `i_mtime` 相对 `class`/`policy` 与 `boot_epoch` 的越狱时间断层（`J6` Tier 1），联合 Bionic `prop_area` 审计 `init.svc.zygote` + `init.svc.surfaceflinger` + `sys.boot_completed` 软重启代际写计数（独立 `J7` Tier 2 防洁净机 GPU Watchdog 误报） |

---

## 三、客户端体验与结构化分析报告

- **紧凑 MD3E 卡片与零截断取证**：采用 `HoneypotViewModel + StateFlow` 托管扫描与更新状态（旋转屏幕不丢数据），主页默认全部卡片折叠保持清爽一屏密度；点击任意探针卡片展开后，无截断展示完整结论摘要、元数据胶囊、核心证据串与按 2 列等宽表格自动排版的全部 `rawEvidence` 字段（延迟构建复制内容、48dp 无障碍触控区）。
- **双语跟随系统与三档深浅色**：原生 `values/strings.xml` + `values-zh/strings.xml` 搭配 `ProbeLocalizer` 实现 100% 界面与全部 52 项探针标题/摘要/中性标识双语自适应（Android 13+ 支持点击直达系统单应用语言设置）；顶栏一键翻转亮暗，设置页提供「跟随系统 / 浅色 / 深色」三档开关与 Android 12+ Material You 动态取色开关。
- **结构化 `.md` 分析报告导出**：在 `Dispatchers.IO` 异步生成并经 `FileProvider` 一键导出规范 Markdown（`.md`）分析文件（安全转义反引号与 HTML 标签，含总览环境表、中文化分域汇总、硬件认证遥测、**3.1 节 SOTER 健康与跨探针联合校验遥测**、置顶异常详情、52 项全量总览矩阵与按技术域折叠的原始取证附录），亦保留原始 JSON 一键复制。

---

## 四、跨版本与多厂商（OEM）实机校准摘要

| 厂商 / 平台 | 已验证 / 适配的真实量产机特异行为 | 零误报处理策略 |
| :--- | :--- | :--- |
| **OnePlus / OPLUS / Realme（一加 15 · OPD2404 · RMX5060）** | `/my_*`、`/mnt/opex`、`overlay-overlay` 只读叠加；TEE KM400 + StrongBox KM300 跨代共存；`/apex/apex-info-list.xml` 无权直读；Trustonic `Kinibi` SOTER TA 未认证返回零哨兵 `fid='0'` 且 `getDeviceId()` 返回 33B ASCII 十六进制串 + `\0` | 四条件只读 `overlay` 白名单；允许跨代 KM 版本；自动切换 API 36+ `KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH)`；`A11 S2` 结合 VINTF HAL 与 AuthKey RSASSA-PSS 验签豁免合法零哨兵回执，`S4` 自动归一化 ASCII 十六进制 + `\0` 设备标识 |
| **Xiaomi / Redmi（小米 17 Pro Max · K80 至尊版 · K60 · HyperOS 3/4）** | HyperOS 3/4 `/mnt/vendor/mi_product/` 与相对 `lowerdir` 只读叠加；国行天玑/高通 StrongBox 离线未预置 RKP；联发科 KeyMint 3.0 `K_attest` 省略 `cA=true`；Android 17 原生 `Update failed for AppUid(...)`；Linux 6.12 原生 `status seq=4/pl=1`；`ISoterService v2` 位于 `/product/app` 且旧槽位 `code=11` 返回空数组 | 扩充 `/mnt/vendor/mi_` 与相对路径白名单；无证明 StrongBox 活体探测识别 `UNPROVISIONED_RKP`；豁免联发科 X.509 模板与 Android 16/17 原生 `AppUid` 文案；`A11 S8` 放行 `code=11 rc=0/len=0` 并将 `/product/app/SoterService` 纳入 `D2`；`D6 (J6/J7)` 穿透 KSU 3.3.1 `selinux_hide` 与 `soft_restart_fix` |
| **Samsung / vivo / Huawei / Pixel** | `/prism`/`/optics`/`/vgc`/`FIVE`/`PROCA`；跨分区 Vendor SPL 合法滞后；华为无 GMS CBG Root；Pixel RKP StrongBox Subject 无字样；旧根 `f92009e853b6b045` 过期 | 放行三星扩展属性；绝不跨分区互比 SPL；识别 Huawei CBG 根；优先以 RKP OID `.30` 判 StrongBox；遵守 Google 旧根非叶子过期豁免 |

---

## 五、目录结构与构建指南（Windows PowerShell）

```text
SideChannelDetector/
├── native-core/
│   ├── include/hb_probe.h           # 公共接口、52 项探针体系位掩码与 raw_arena 定义
│   ├── src/
│   │   ├── hb_syscall_arm64.h       # ARM64 raw svc #0、cntvct/midr 与修复的 x30 XPACLRI 工具
│   │   ├── hb_internal.h            # 内部快照、smaps(Locked/lo)、VFS/C3(V1)/C7 与 statx 结构
│   │   ├── hb_snapshot.c            # Phase 0a 快照、安全管道读内存、Phase 1 VFS/C1+/C3+(V1+-ENOENT)/C7 热点遍历与 OEM 白名单
│   │   ├── hb_engine.c              # Phase 0->5 拓扑调度器与单探针 CSV 解析
│   │   ├── hb_ksu.c                 # C1+-C9 / B6(含 user_notif 锁步) / B14(1.5s 封顶) / D1A / D2S(J1) / D3+(J3) / D4 / D5 / D6(J6/J7) 实现
│   │   ├── hb_zygisk.c              # B1(ZN-4) / B3 / B4(ZN-3/5+LSP-A2) / B5+ / B10(ZN-2) / B11 / B12(sigaction)
│   │   ├── hb_b2_appzygote.c        # B2(:probe_b2) & B9/B13(TSY-T1/T2)/D1/D2+(AppZygote + RO Scope)
│   │   ├── hb_keystore_binder.c     # A4 Native libbinder_ndk + A9+ 预言机 + A10 getKeyEntry 特征提取 & 无头 Vulkan GPU
│   │   └── hb_json.c                # 动态扩容严格 RFC 8259 ASCII JSON 序列化器
│   └── cli/main.c                   # 独立 ARM64 CLI (支持 --probe / --phase / --raw)
├── app/src/main/
│   ├── assets/attestation_status_snapshot.json  # Google 官方 Key Attestation CRL 离线快照 (1,822 条)
│   ├── cpp/                         # CMakeLists.txt、jni_bridge.c(含 SOTER HAL prop_area 枚举)、hb_io_early.c(B15)、16KB 空库
│   ├── res/                         # 蜜罐自适应图标、EN/ZH 双语资源、DayNight 主题、dataExtractionRules、FileProvider
│   └── java/com/scdetector/app/     # HoneypotViewModel / KeyAttestation(A1-A10) / SoterProtocolProbes(A11 S1-S11) / HmaRemote(B6-B8+) / Batch2Isolated / ZygiskArt(B8A) / EarlyIo(B15) / UpdateChecker / MarkdownReport / MD3E UI
├── soter-core/                      # 离线集成的官方 Tencent/soter :soter-core 库模块 (BSD-3-Clause, 见 soter-core/LICENSE)
├── soter-stubs/                     # API 37+ 编译期 compileOnly 存根模块（0 字节打入 APK DEX）
├── docs/
│   ├── ARCHITECTURE_AND_PROBES.md   # 深度架构、探针原理与兼容性详解
│   └── REFERENCES_AND_SOURCES.md    # 全部参考项目、规范来源与致谢说明
├── update.json                      # 仓库级版本清单（供设置页手动检查更新）
├── README*.md                       # 多语言自述文档（简中 / EN / 繁中 / 日本語）
├── keystore.properties.example      # Release 签名配置模板（请勿提交真实密钥）
└── LICENSE                          # MIT License
```

### 1. 编译独立 ARM64 CLI (`hb_cli`)
```powershell
$clang = "$env:LOCALAPPDATA\Android\Sdk\ndk\27.3.13750724\toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android33-clang.cmd"
New-Item -ItemType Directory -Force -Path ".\build-cli" | Out-Null
& $clang -O2 -Wall -Wextra -Wno-unused-parameter -fno-use-cxa-atexit `
  -I ".\native-core\include" -I ".\native-core\src" `
  ".\native-core\cli\main.c" `
  ".\native-core\src\hb_snapshot.c" `
  ".\native-core\src\hb_engine.c" `
  ".\native-core\src\hb_ksu.c" `
  ".\native-core\src\hb_zygisk.c" `
  ".\native-core\src\hb_json.c" `
  -ldl "-Wl,-z,max-page-size=16384" `
  -o ".\build-cli\hb_cli"
```

### 2. 编译 Android APK（Debug / Release）
```powershell
# Debug 构建（无需本地 keystore）
.\gradlew.bat :app:assembleDebug

# Release 构建（先复制 keystore.properties.example 为 keystore.properties 并填入本地密钥）
.\gradlew.bat :app:assembleRelease
```

### 3. 单探针 / 主题调试命令示例（PowerShell）
```powershell
# 单探针或全量自动扫描（导出结果至应用私有目录 latest_report.json 与 latest_report.md）
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe A8 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe B9,B10,B11 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true"

# 切换深浅色主题或直达设置页
adb shell "am start -n com.scdetector.app/.MainActivity --es theme dark --es tab settings"
```

---

## 六、参考规范与数据来源

完整规范引用、内核源码依据与开源社区参考列表请参阅：[docs/REFERENCES_AND_SOURCES.md](docs/REFERENCES_AND_SOURCES.md)。
