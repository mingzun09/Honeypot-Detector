# Honeypot Detector v2.4 架构设计、蜜罐探针原理与兼容性详解

**简体中文** · [English](ARCHITECTURE_AND_PROBES.en.md) · [繁體中文](ARCHITECTURE_AND_PROBES.zh-TW.md) · [日本語](ARCHITECTURE_AND_PROBES.ja.md)

> **声明**：本项目及其全部设计文档与实现均由 **Gemini Neon** 生成，**仅供参考与安全研究学习，不代表任何检测能力**。

---

## 一、自污染分析与 6 阶段执行流水线

在无 Root `untrusted_app` 沙盒中，多个探针如果无序混跑，会产生严重的**自污染（Self-Pollution）**，例如：
1. 先执行 `fork()` 或磁盘 `.so` `mmap(PROT_READ)`，会扰动父进程页表、`smaps` CoW 计数与 VMA 布局，进而污染后续 `B1`/`B4` 内存审计；
2. 主进程内主动 `dlopen()` 会永久改变 `solist`、`[anon:linker_alloc]` 空闲链表与脏页，且在带 UI 进程中 Compose/Skia/Vulkan 会提前消耗 Linker 槽位；
3. 对自身 UID 调用 `setpriority(PRIO_USER, my_uid, +10)` 会无权限需求地永久降低本进程调度优先级（改传 `-20` 可在 `find_user()` 之后因权限不足返回 `-EACCES`，达到零副作用等效观测）；
4. 并发 `Signature.initSign()` 硬件槽位压测若先于常规 KeyMint 认证运行，会触发安全芯片 LRU 驱逐干扰正常密钥操作。

因此 `v2.4.6` 在 [hb_engine.c](../native-core/src/hb_engine.c)、[hb_snapshot.c](../native-core/src/hb_snapshot.c) 与 [HoneypotViewModel.kt](../app/src/main/java/com/scdetector/app/HoneypotViewModel.kt) 中强制实施以下拓扑序（Phase 0–1 原生快照完成后，再由 `HoneypotViewModel` 并发扇出独立 Binder/隔离进程引擎，兼顾零自污染与 50%–70% 提速）：

| 阶段 | 模式 | 执行内容与隔离机制 | 消费探针 |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 归拢式 | 全部走 ARM64 raw `svc #0`（绕过用户态 `libc` Hook），最先冻结 `/proc/self/smaps`、`maps`、`auxv`、`mountinfo`/`mounts`/`mountstats`（记录精确 `errno`）、`/proc/self/fd`、`dl_iterate_phdr`、`/dev/__properties__/property_info` | `B1`, `B3`, `B4`, `B5(GOT/Env)`, `B10`, `B12`, `C6+`, `D3+`, `D6` |
| **Phase 0b** | 归拢式 | 在 Phase 0a 快照冻结后，再对核心系统 ELF 逐一 `mmap(PROT_READ)` 磁盘文件比对 `.text`（上限升至 32MB 覆盖完整 `libart.so`）并立即 `munmap` | `B5+(.text)` |
| **Phase 1** | 归拢式 | 复用 `mountinfo` 按只读分区配额单次有界遍历（`getdents64` + `statx` + `statfs` + `O_PATH` `readlink`/`fdinfo`/`statfs` + `lgetxattr`/`llistxattr` + 非限流 13 热点只读文件与热点目录 + 目录 `lseek`），同时收集代表性只读样本供 Phase 3 复用 | `C1+`, `C3+`, `C5`, `C7`, `C8` |
| **Phase 2** | 归拢式 | 一次生成标准 KeyMint 密钥矩阵（TEE EC×2 / RSA-2048 / StrongBox EC / `AttestKey` / `DeviceProps` / `K_sentinel`）并执行只读 ART / PMS / Settings 审计（进程级缓存 CRL 与 VINTF，移除死密钥生成） | `A1`, `A2`, `A3`, `A7`, `A8+`, `B7`, `B8+`, `B8A` |
| **Phase 3** | 分段式 | 低副作用单点挑衅：`A4`（Native `libbinder_ndk`）、`B11`（`@lsp_dex2oat` 抽象 Socket）、`C2`（一次性 `fork()` 子进程零 `malloc` `mmap` + `W_OK`）、`C4`（`renameat2`）、`C9`（`inotify` `fdinfo` 底层 `sdev`/`ino`/`fhandle`）、`B6`（`setpriority(-20)` + `SECCOMP_RET_USER_NOTIF` 主动切换锁步 + 锚点 UID）、`D2S`（SELinux 强制态） | `A4`, `B11`, `C2`, `C4`, `C9`, `B6`, `D2S` |
| **Phase 4** | 分段式 | 高副作用强隔离：KeyMint 严格串行先 `A6` 后 `A5` 再 `A9+` 与 `A10`（`finally` 排空所有操作句柄并删除临时别名）；`D4`（`MIDR_EL1` 绑核）、`D1A`（`PROT_NONE` 哨兵页 + `SIGSYS`）、`D5`（32MB 冷页 + `__NR_truncate` 零 `malloc`）、`B14`（绑 `CPU 0` 4 对 ABBA 零 `malloc` + 64 次标定与 1.5s 硬超时封顶）各自运行于独立一次性 `fork()` 子进程 | `A6`, `A5`, `A9+`, `A10`, `D4`, `D1A`, `D5`, `B14` |
| **Phase 5** | 分段式 | 跨进程隔离（非主线程后台 Binder IPC）：`A11` 生物认证硬件密钥协议与隔离跨 UID 核验；`B2` 在短命无 UI 进程 `:probe_b2` 中执行；`B15` 在等长 46B 极早无 UI 进程 `IoN` / `IoI` 中执行；`B9`/`B13`/`D1`/`D2+` 在系统合法的 `AppZygote`（`u:r:app_zygote:s0`）与 `IsolatedProcess`（`u:r:isolated_app:s0`）中执行 | `A11`, `B2`, `B9`, `B13`, `B15`, `D1`, `D2+` |

---

## 二、4 大技术域探针原理解析

### 域 A：TEE / KeyMint / Keystore2 与生物认证硬件密钥协议（`A1–A11`）

- **`A1`（`PURPOSE_ATTEST_KEY` 双引擎一致性与跨级隔离）**：
  - 现代软件 TEE 模拟框架常采用混合架构（默认透传真实硬件生成普通密钥再重签，但遇到 `PURPOSE_ATTEST_KEY` 时因无法导出硬件私钥，被迫切入内置软件 `kmr-ta` 生成父/子密钥）。
  - 同一 TEE 内对比常规 `K_norm` 与 `setAttestKeyAlias("K_attest")` 签出的 `K_child`，检查签名验签、`BasicConstraints(cA=true)`、`keymasterVersion`/`attestationVersion`、`RootOfTrust`、`Tag 724 (MODULE_HASH)` 字节与 `Tag 701` 层级是否完全同源；同时验证 `PURPOSE_ATTEST_KEY | PURPOSE_SIGN` 混合用途（KeyMint 2+）与 TEE 跨级签发 StrongBox 子密钥均被硬件拒绝。
- **`A2`（证书链密码学、RFC 5280 `AKI↔SKI`、四维 StrongBox 与跨算法签发）**：
  - 内置 2016–2026 Google 官方硬件根 DER SHA-256 集合（含 2025 EC P-384 `Key Attestation CA1` 与 2026 `PQC Key Attestation CA1`），并豁免华为无 GMS 设备锚定 Huawei CBG Root 及小米 `-74` 未预置异常；
  - 严格校验每级证书的 `AuthorityKeyIdentifier (2.5.29.35)` 与上级 `SubjectKeyIdentifier (2.5.29.14)` 一致；
  - 交叉核验 `PackageManager.hasSystemFeature(FEATURE_STRONGBOX_KEYSTORE, ver)`、`/vendor/etc/permissions/*strongbox*`、VINTF 清单（`/vendor/etc/vintf`、`/odm/etc/vintf`）与实际 StrongBox 可达性（允许跨代版本号如 TEE 400 vs StrongBox 300）；
  - 校验 TEE ↔ StrongBox 中间证书隔离，以及长期 Factory（>365 天）EC 中间证书不得跨算法签发 RSA 叶子。
- **`A3`（规范 DER、`Tag 709/724`、`Tag 710–717` 与 Vulkan 物理 GPU 交叉）**：
  - 自研严格规范 ASN.1 DER 解析器，核验 `AuthorizationList` Tag 严格升序与最短长度编码；兼容 `Tag 724 MODULE_HASH` 位于 `softwareEnforced`（规范）或 `hardwareEnforced` 且长度须为 32 字节；
  - 主动调用 `setDevicePropertiesAttestationIncluded(true)`：捕获 `-66` 时降级 `UNAVAILABLE`（兼容未烧录机型），若调用**成功却返回 0 个 Tag 710–717** 则构成协议违背；成功时与 AOSP 多分区属性集合（`*_for_attestation`/`vendor`/`odm`/`system`/`Build`）大小写不敏感比对；
  - 通过无头 `dlopen("libvulkan.so")` 调 `vkGetPhysicalDeviceProperties` 获取物理 GPU `vendorID`（如高通 `0x5143`）与 `deviceName`，与品牌/型号属性交叉核验。
- **`A4`（Native `libbinder_ndk` `IKeystoreService` Stable AIDL 审计）**：
  - 通过 `dlsym` 解析 `libbinder_ndk.so` 符号并定义 `android.system.keystore2.IKeystoreService` / `IKeystoreSecurityLevel` 的 `AIBinder_Class` 后执行 `AIBinder_associateClass`，向原生服务与 TEE/StrongBox 句柄发送 Stable AIDL 元事务 `getInterfaceVersion (0x00ffffff)` 与 `getInterfaceHash (0x00fffffe)`，验证三者版本与 SHA-1 哈希同源且连续两次 `getSecurityLevel(TEE)` 返回同一单例句柄。
- **`A5` & `A6`（KeyMint 协议边界与 StrongBox 硬件约束）**：
  - `A6` 测试 `0B`/`128B`/`129B` Challenge 精确边界、`setMaxUsageCount(1)` 硬件防复用、`X25519`（`PURPOSE_AGREE_KEY` 不得置 `digitalSignature`）与 `Ed25519`；
  - `A5` 在 `A6` 之后测试 StrongBox 禁区算法（EC P-384 / RSA-4096 / X25519 必拒）与 8 路并发 `Signature.initSign()` 的硬件 LRU 驱逐现象并在 `finally` 中全部排空释放。
- **`A7`（`RootOfTrust` 同源补丁、时间因果律与持久化哨兵 `K_sentinel`）**：
  - 同源核对 `osPatchLevel`/`bootPatchLevel`/`vendorPatchLevel`（绝不跨分区互比，规避 Vendor SPL 合法滞后 1–6 个月）；
  - 新增时间因果律审计（`certOsPatch`/`certVendorPatch` 超前 `max(ro.build.date.utc, ro.vendor.build.date.utc)` 超过 90 天触发 Tier 2，反制 `resetprop` + 证书联手伪造未来安全补丁）及 `sys.usb.adb.disabled` 纯空白字符（单空格 `0x20`）检测（Tier 1 命中 OMK `service.sh` 残痕）；
  - 首次运行生成持久密钥 `hb_sentinel_v2` 锚定其证书链 SHA-256，后续会话读取比对，检测对既有硬件密钥证书链的静默修改。

- **`A8`（RKP `ProvisioningInfo` CBOR + Google 官方 CRL + API 36 `MODULE_HASH` + 6 态 `eGreen`/`fOrange` 判别）**：
  - 零依赖 RFC 8949 CBOR Map 解码器解析 RKP 证书链 `ProvisioningInfo (OID 1.3.6.1.4.1.11129.2.1.30)` 的 `attested_entity (4)`、`vb_state (8)`、`certs_issued (1)`、`is_lost_device (6)`，克制「复用真机 RKP 中间证重签叶子」；
  - 内置 1,822 条 Google 官方离线 CRL 快照（`assets/attestation_status_snapshot.json`），同时匹配 hex/decimal 序列号并遵守 `f92009e853b6b045` 非叶子过期豁免；结合 `vintfRkpTee == false` 时产出过期短周期 RKP 批次链检测静态 `omk-local-rkp` 离线 Keybox；
  - 在 Android 16/17（API 36+ & KeyMint ≥ 400）调用 `KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH)`，不仅与证书 `Tag 724` 逐字节比对 SHA-256，还在 **`A8+`** 中完整解析 `SET OF Module { name, version }` DER 序列并与 `/apex/apex-info-list.xml` 活跃 APEX 版本号交叉闭环；
  - 输出严谨的 6 态工程判别：`NATIVE_GREEN` / `SELF_SIGNED_YELLOW` / `NATIVE_ORANGE` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)` / `FAILED_RED`；同时在 `A2` 补齐 `teeRsa`/`sbAttempt` 全链验签及无证明 StrongBox 活体探测，在 `A1` 兼容联发科天玑 KeyMint 3.0 模板并严查单边 Tag 724 缺失。

- **`A9+`（Keystore2 合成句柄与异常链蜜罐预言机 — `OMK-1`/`OMK-2`/`OMK-4`/`OMK-5` + `TAG_EARLY_BOOT_ONLY`）**：
  - 严格运行在无 Root `untrusted_app` 沙盒内，经共享进程级 `libbinder_ndk` 类定义直连 `IKeystoreService/default` 与 `IKeystoreSecurityLevel(TEE)`，并在 `A8` 之前运行以自动联动 `eGreen` 分类：
  - **`OMK-1`（Tier 1）**：对 EC-P256 `IKeystoreOperation` 执行 `abort()` 后再次对同一句柄调用 `finish()`；OMK `injector` 合成载体直接短路返回空消息体的裸 `EX_SERVICE_SPECIFIC(-28)`（`psz <= 24 B`，而同设备 `getKeyEntry` 返回正常 Rust 上下文），原生 AOSP `KeystoreOperation::with_locked_operation` 恒返回非空 `anyhow` 调用栈；
  - **`OMK-2`（Tier 1）**：主动向 `getKeyEntry`/`deleteKey`（不存在别名）、EC-SIGN 句柄 `updateAad()`、`importWrappedKey(blob=null)` 与 256B 超长 `challenge` 触发协议错误，提取 AOSP Android 12–18 历史上从未出现过的两类异源源码/脱敏签名：`keystore2/src/db.rs`（AOSP 恒为 `database.rs`）与 `alias_present=... blob_present=...`（AOSP 恒打印 `KeyDescriptor { ... }`；已基于一加 15 Android 17 实测剔除原生 `Update failed for AppUid(...)`）；
  - **`A9+` `TAG_EARLY_BOOT_ONLY`（Tier 1）**：按 AOSP KeyMint VTS 规范创建带 `0x70000131` 的密钥后主动调用 `createOperation()`，原生硬件（如实测高通 KeyMint 4.0）必返 `EX_SERVICE_SPECIFIC(-73 EARLY_BOOT_ENDED)`，若在启动完成后仍放行操作则实锤合成 KeyMint HAL；
  - **`OMK-4`（Tier 2）**：绕过 Java 缓冲直连 15 次 16B `AES-128-GCM update()`，引入 5 次 `getInterfaceVersion()` 无 TA Binder RTT 基线归一化，捕获 OMK 默认 `ta_operation_delay_ms = [9, 21]` 造成的人工延迟地板；
  - **`OMK-5`（Tier 2，高通 SoC 门控）**：仅在确认高通 `Vulkan GPU 0x5143` 且 `kmVer == 100` 时执行 17/35 阶梯并发槽位与 `TAG_MIN_SECONDS_BETWEEN_OPS` 校验，识别 `kmr-ta` 与真实高通 QTI 硬件的差分。
- **`A10`（密钥特征闭环与包装导入差分 — `H1`/`H1b`/`H3a`/`H4a`, Tier 1）**：
  - **`H1` / `H1b`**：经 `libbinder_ndk` 直调 `IKeystoreService.getKeyEntry()` 解析底层 KeyMint 返回的硬件特征数组，交叉比对证书 `hardwareEnforced` 扩展与 EC/AES 密钥硬件特征，捕获仅篡改证书链或软件生成层特征分裂；
  - **`H3a`**：按 AOSP CTS `SecureKeyWrapper` 规范构造包装密钥执行 `importWrappedKey` 差分校验；
  - **`H4a`**：对普通直签密钥与 `setAttestKeyAlias` 派生密钥分别核验 `setMaxUsageCount(1)` 硬件单次约束在双路径上的一致性。
- **`A11`（生物认证硬件密钥协议与边界校验 — `S1–S7`, Tier 1）**：
  - 离线集成官方 `Tencent/soter`（`:soter-core`，BSD-3-Clause，搭配编译期 `compileOnly` `:soter-stubs` 兼容 API 37+），支持华为/荣耀 `CertSoterCore`、`SoterCoreBeforeTreble` 与现代 `SoterCoreTreble`（非支持及海外原生 ROM 优雅降级 `UNAVAILABLE`，零误报）；
  - **`S1`/`S1b`**（纯 `BigInteger` RSASSA-PSS 离线验签识别公开软件参考根、全零 RSA 签名、固定占位公钥 SPKI、已知公共中继 `cpu_id`/SPKI、全零 `cpu_id` 及非正 `counter`）、**`S2`**（结合 VINTF SOTER HAL 探测、纯大数 AuthKey RSASSA-PSS 验签与 challenge/UID 校验的协议级 6 分支分类：豁免联发科 Trustonic Kinibi 等原厂零哨兵 `fid='0'` 回执，精准捕获非零 `fid`、高通 QSEE 空 `fid` 与跨厂商伪造签名）、**`S3a`/`S3b`**（截断 Parcel 裸 `IllegalArgumentException(msg=null)` 与尾随真别名分叉）、**`S4`**（`ASK`/`AuthKey`/`getDeviceId` 三端 `cpu_id` 闭环 + 隔离进程跨 UID 一致性）、**`S5`/`S6`**（调用者 UID 回显与 AuthKey←ASK 签名链）、**`S7`**（已绑定存活服务 ↔ `PackageManager` ↔ `Os.lstat(-ENOENT)` 可见性闭环）、**`S8`**（硬件 SOTER TA/ATTK 存活性判定，识别解锁 BL 后 `genAskRc=-20`/`askRc=-5`/`devIdRc=-20` 或 `initSigh` 失败为 `KEY_OR_TA_DAMAGED` 而非误报 `CLEAN`）、**`S9`**（官方 `SoterCore` SDK ↔ 原始 Binder 交叉核验与生物识别能力遥测）、**`S10a`/`S10b`**（经 Bionic `prop_area` 审计底层 HAL 全程 `stopped` 接管与异常高频重启风暴，Android 14+ SELinux 不可读时自动静默降级）、**`S11a–S11d`**（解绑态用户冻结 `DISABLED_USER`、禁用+HAL运行、未安装与磁盘只读 APK 直读核验），以及 **联合 `C3`/`C5`/`D2` 反隐藏升级**（当 `A11` 单点见 `UNSUPPORTED` 而 `C3` 只读系统 `app` 目录出现隐藏空洞、`C5` 出现系统 `app`/SoterService 遮蔽挂载或 `D2` 三进程在 `/system_ext/app`/`SoterService.apk` 视野分裂时，将 `A11` 联合升级为 Tier 1 `DETECTED (+70)` `FROZEN_OR_HIDDEN`，并交叉标记 KeyMint↔SOTER 跨 TEE 信任根分裂）。

### 域 B：运行时、进程空间与系统服务（`B1–B15`）

- **`B1`（核心 ELF `smaps` 三维物理不变量）**：
  - 仅针对 6 个 Zygote 预加载核心库（`app_process64`、`libc.so`、`libandroid_runtime.so`、`libart.so`、`libbinder.so`、`linker64`，排除 fork 后动态加载库与 16KB 兼容模式低对齐库）；
  - 核验 `r-xp` 段 `Private_Dirty == 0 && Shared_Dirty == 0 && Anonymous == 0`、精确 `PT_GNU_RELRO` 区间（仅 Zygote 孵化进程）`Private_Dirty == 0`，以及 ARMv9 `PT_NOTE(GNU_PROPERTY_AARCH64_FEATURE_1_BTI)` 与 `smaps VmFlags: bt` 一致性。
- **`B2`（无 UI 隔离进程 `:probe_b2` LinkerBlockAllocator LIFO 挑衅）**：
  - 在不含 Compose/Skia/GPU 的短命进程中记录 `dl_iterate_phdr` 基线与 `linker64` `solist`（兼容 `__dl__ZL11solist_head`），再依次 `dlopen` 两个纯 C 16KB 对齐空库 `libhb_dummy_a.so` 与 `libhb_dummy_b.so`，观测计数器一致性、LIFO 历史槽位回弹及无 GPU 环境下的匿名可执行页。
- **`B3`（Bionic `[anon:atexit handlers]` 指针合法性与重压实代数不变量）**：
  - 遍历 `[anon:atexit handlers]` 全部 24B `{fn, arg, dso}` 条目，剥离 ARM64 PAC/TBI/MTE 高位标签后校验 `fn` 落于已登记 `.so` `r-xp` 段、`dso` 落于已登记 ELF `PT_LOAD` 区间（含 `[anon:.bss]`）；
  - 同时解析 `libc.so` `.symtab` 中的单体 `_ZL7g_array` 或 Clang LTO 拆分符号 `_ZL7g_array.0..4`，通过结构自检后依据动态页容量 `g_pg / 24`（4KB=170 槽，16KB=682 槽）核验 Bionic `recompact()` 数学不变量。
- **`B4` & `B5`（VMA↔Linker 三向闭环、反伪装 JIT、全量 GOT / `.text` 与密封 `memfd`）**：
  - 真实 ART JIT 可执行映射需验证为 `MAP_SHARED`（`r-xs`）且与同 `inode` 的 `/memfd:jit*` 成对出现（或 Android 13 `[anon:dalvik-jit-code-cache]`）；
  - 未登记可执行 VMA 同步识别 ARM64 `\x7fELF`（校验 `EM_AARCH64`）及抹头匿名 ELF 三段聚类（`r-xp` + 紧邻 `r--p` 脏页 + `rw-p`）；当进程加载 GPU/WebView/Flutter/X5 时对无头无聚类纯匿名可执行页降级防误报；
  - `B5` 扩展至全量 `dl_iterate_phdr`（至多 256 库）的 `R_AARCH64_JUMP_SLOT` 审计，辅以 Phase 0b 核心库 `.text` 字节比对、`fcntl(F_GET_SEALS)` 只读密封非 JIT `memfd` 检查与非 `/dev/socket/` 的 `SO_PEERCRED uid==0` Socket 检查。
- **`B6` / `B7` / `B8`（远端 `system_server`、跨服务一致与 `find_user` 审计）**：
  - `B6` 采用无降权 `setpriority(PRIO_USER, u, -20)` 与 Profile 感知窗口（`myUserId = uid / 100000`），并辅以零权限 `MediaProvider`/默认桌面存活锚点 UID；**`v2.4.2` 新增零噪声 `SECCOMP_RET_USER_NOTIF` 主动上下文切换锁步不变量**：原生 `getpriority`/`setpriority` 仅持非睡眠读锁，连续 32 次调用的 `/proc/thread-self/status` `voluntary_ctxt_switches` 增量为 `0`，而 `SECCOMP_RET_USER_NOTIF` 必经 `wait_for_completion_interruptible()` 调度睡眠，32 次调用精确产生 `>= 28`（实机 `32/32` vs `getpid` `0/0`），即使未来同步拦截 `setpriority` 或隐藏列表为空仍可 100% 检出；
  - `B7` 交叉校验 `Settings.Global.ADB_ENABLED`（`call` vs `query`，**Android 17 / API 37+ 自动跳过原生脱敏为 `0` 的跨通道比对**）、Bionic 共享内存 `init.svc.adbd` 与粘性 `USB_STATE` 广播（使用 `RECEIVER_NOT_EXPORTED` 兼容 Android 14+），以及只读系统包与自身 `InstallSourceInfo` 签名闭环（兼容 `adb install` `com.android.shell` 空签名信息）；
  - `B8` 核验 `PackageManager` 内部等价类、`IWebViewUpdateService` 反查、核心 UID 锚点，以及 ART 纯 Java 方法 `Modifier.isNative` 与沿父类链定位的 `ApplicationPackageManager.mPM`。

- **`B9`（`AppZygote` 动态 SEPolicy 与 AOSP CTS `neverallow` 预言机 — `ZN-1` + `LSP-B2`）**：
  - 在 `u:r:app_zygote:s0` 中动态解析 `/sys/fs/selinux/class/*/index` 与 `perms/*`（零硬编码，Android 13–18 通用），探测专属类型 `unshare_lock_file`（Zygisk Next 1.5.x）与 `lsposed_file`（LSPosed v2.2.x），并校验违反 AOSP CTS `neverallow` 的全局策略边（`system_server:self execmem`、`zygote:self sys_chroot + nsfs:{open,read}`、`system_server -> apk_data_file:file execute`；排除原厂 AOSP `zygote.te` 为 ART JIT 合法授予的 `zygote:self execmem`）。
- **`B10`（`[anon:cfi shadow]` 零残影不变量 — `ZN-2`）**：
  - 按 `sysconf(_SC_PAGESIZE)` 分块调用 `mincore()` 仅扫描已驻留的 `[anon:cfi shadow]` 物理页（0 B RSS 增量），捕获与全部 `dl_iterate_phdr()` 对象及 `[vdso]` 零交集的永久残留 `0x0001` (`CFIShadow::kUncheckedShadow`) 256 KiB 颗粒，**100% 穿透 Zygisk Next 内置链接器 + 匿名内存 + `DLCLOSE` 完整自卸载**。
- **`B11`（`@lsp_dex2oat<stat_hex>` 抽象 UNIX Socket 预言机与降级审计 — `LSP-B1` + `LSP-B3`）**：
  - 按 `dex2oat` 实证算法从 `/apex/com.android.art/bin/dex2oat*` 的 5 维 `stat()` 字段（`st_ino`/`st_dev`/`st_mtim.tv_nsec`/`st_mtim.tv_sec`/`st_size`）低 nibble 优先派生 40 字节抽象 Socket 名，利用 Linux `unix_stream_connect()` 哈希查表先于 SELinux 鉴权的 `EACCES` vs `ECONNREFUSED`（附阴性对照组）精确差异；在 Android 16/17 `untrusted_app` SELinux 禁止 `dex2oat_exec:file getattr` 时优雅降级为 `UNAVAILABLE`（CLI 与允许 `stat` 的系统上直连命中），辅以 `dalvik.vm.dex2oat-flags` 与 `faccessat(W_OK)` 降级检查。
- **`B12`（`sigaction` 信号处理器归属与 `sigaltstack` 闭环审计）**：
  - 只读调用 `sigaction(sig, NULL, &old)` 审计 `SIGSEGV`/`SIGBUS`/`SIGILL`/`SIGTRAP`/`SIGABRT` 与 `sigaltstack(NULL, &oss)`（耗时约 10 µs），经修复后的 ARM64 `x30 XPACLRI` 剥离 PAC 位后校验全部活跃处理器均落于已注册文件映射 `.so` `PF_X` 内且备用信号栈不在可执行/删除 VMA 中，完全免疫 GPU/WebView 干扰，击穿 LSPlant Trap Hook / Frida / 匿名异常流劫持。
- **`B13`（Tosya 确定性双联预言机 — `TSY-T1` + `TSY-T2`）**：
  - 针对 `Rouyashiki/Tosya` 在内核态拦截 `getpriority(PRIO_USER)` 与目录查表的隐藏机制，构造两条零误报确定性不变量（Phase 5 `AppZygote` + `IsolatedProcess`）：
  - **`TSY-T2`（`AppZygote` `cgroup.events` `populated 1` ↔ `getpriority` 选择性裂脑）**：彻底弃用会在 App 卸载/退出残留空 `pid_*` 目录时误报的 `lstat`/`st_nlink >= 3`，改为 raw `openat(O_RDONLY)+read()` 读取 `uid_<U>/cgroup.events` 校验内核原子活体标识 `"populated 1"`（先验自身锚点 `uid_<my_uid>/cgroup.events` 必须可读且为 `populated 1`，若 SELinux 无 `cgroup_v2:file read` 或 Android 18 收紧返回 `EACCES (13)` 则安全降级 `UNAVAILABLE`）；命中需通过 **5ms 间隔双轮防竞态** 并满足 **`prioVisibleOther > 0`**（将选择性隐藏的 `Tosya` 与全局阻断 sibling UID 的 `fgetpriority` 彻底分离，`fgetpriority` 统一交由 `B6` 归因）；
  - **`TSY-T1`（`IsolatedProcess` ART Profile 双路径裂脑）**：在 `mountinfo` 确认 `/data/misc/profiles/cur` 未被 Zygote `appDataIsolation` `tmpfs` 遮蔽时，交叉比对 `/data/misc/profiles/cur/0/<pkg>` 与 `/data/misc/profiles/ref/<pkg>` 与 `/data/user{,_de}` 的存在性差异。
- **`B14`（用户优先级查询跨阈值响应阶跃异常 — `TSY-H1`, Tier 2）**：
  - 专攻内核 `find_user` `<10000` 快路径与规则查询慢路径之间的正向阶跃：在 Phase 4 一次性零 `malloc` `fork()` 子进程内绑 `CPU 0`，先校验 `otherAppVisible >= 2` 门控并执行 **64 次延迟标定（单次 `> 8 µs` 立即退出，且整体 ABBA 采样设置 `1.5 s` 硬超时封顶，防止用户态 `SECCOMP_RET_USER_NOTIF` 拦截导致长时阻塞）**，随后对 5 个动态验证不存在（`-ESRCH`）UID 执行 3 轮 4 对对称 ABBA 交错批次采样（阴性双控制对 `8998→9998` / `19997→19998` 须平坦 `< max(8ns, 3%)`；双跨界对 `9998→19998` / `9997→19997` 须呈正向阶跃 `>= +8ns & >= +5%`、信噪比 `>= 3.5×`、对称比 `<= 2.5×` 且 3/3 轮稳定通过）。
- **`B15`（进程早期读写记账与通道自检 — `early_io_accounting`, Tier 2）**：
  - 针对 Linux 内核 `task_io_accounting`（`copy_process()` 清零、只增不减、用户态不可抹除）构造三层抗 OEM 误报增强体系（[hb_io_early.c](../app/src/main/cpp/hb_io_early.c) + [EarlyIoProbes.kt](../app/src/main/java/com/scdetector/app/EarlyIoProbes.kt)）：
  - **Release 包零副作用解锁**：针对 Release APK `PR_SET_DUMPABLE=0` 导致内核 `task_dump_owner()` 将 `/proc/self/task/*/io` 置为 `root:root (0400)` 的问题，采样瞬间临时切换 `prctl(PR_SET_DUMPABLE, 1)` 并立即还原 `0`（零 `syscr`/`syscw` 扰动）；
  - **Layer 1（纯 `ioctl` Binder 零增量自校准）**：预热后包裹原生 `IKeystoreService.getInterfaceVersion()`（纯 `binder_ioctl` 不经 `vfs_read`/`vfs_write`），2/2 轮出现额外 `syscw`/`wchar` 触发，与 OEM 启动基线 0 耦合；
  - **Layer 2（内核 `signal->ioac` 幽灵已退出线程守恒律）**：精确计算 `whole - Σ(other_live) - (self_before + {syscr:1, rchar:N})` 恢复内核 `signal->ioac`，2/2 轮出现 `norm.ghost.syscw >= 2 && iso.ghost.syscw == 0` 触发；
  - **Layer 3（极早主线程 + 等长 `46/46` 进程名 + 双向二进制短写密度）**：在 `HbAppComponentFactory.instantiateClassLoader()`（早于全部 `ContentProvider`/`Application.onCreate`）冻结同为主 Zygote 孵化的等长 46B 进程 `IoN` vs `IoI` 的主线程 `/proc/self/task/<pid>/io`，剔除 64KB 原生读差，要求 `dSyscr >= 5 && dSyscw >= 4 && dWriteBytes == 0 && dIpcWchar ∈ [-128, dSyscw * 28]`（将 `3–28 B/write` 二进制 Socket 握手与 `40–150+ B/write` OEM `logd` 文本日志分离）并经 `2/2` 轮全新 PID 冷启复核（一加 15 同机对照实证：全关模块 `0/100` `CLEAN`，开启 Zygisk+LSPosed 未进作用域稳定 `dW=+5, dIpcW=+18 B, avgW=3.6 B/w`；纯净 Ace 5 至尊版 `PLC110` 实测 `dR=+2, dW=-1, dIpcW=-52 B` `CLEAN`）。
- **针对闭源隐身的既有探针增强（`B5+`/`B8+`/`ZN-3..5`/`LSP-A1..2`）**：
  - `B1` 新增全量 ELF `PT_GNU_RELRO` 匿名化 + 同 `inode` 孤立 `---p` 影子备份 VMA 对称探测（并排除 16KB 兼容库与多命名空间同 inode 合法间隔）；
  - `B4` 全面改为 `mincore()` + Seccomp/MTE 安全管道读内存（零 RSS 膨胀、零 TOCTOU/MTE 崩溃），涵盖 `[anon:zn_tls_alloc]` / `"LMA\x01"`、`"/jit-cache"` 与 `LSP-A2` `mlock` 跳板；
  - `B5+` 将 `.text` 比对上限升至 **32MB**（覆盖完整 `libart.so`），并在 `DT_JMPREL` 之外补齐 `DT_RELA R_AARCH64_GLOB_DAT` (`STT_FUNC`，击穿 `-fno-plt`) 与核心系统调用包装符号的 `dladdr` 函数入口精确校验；
  - `B8+` / `B8A` 补齐 WebView/Launcher/MediaProvider/IME/A11y 跨服务可见性闭环、沿 OEM `PackageManager` 完整父类链审计 `Modifier.isNative`、`ActivityThread.sPackageManager` 代理与 `LSP-A1` `Resources()` 构造器突变检测。

### 域 C：VFS / 元模块 / Kasumi API 19 / 挂载拓扑（`C1–C9`）

- **`C1+`（纯 EROFS `statx` 驱动层元数据指纹 + Kasumi/NoMount 合成 Inode & 虚目录 xattr — `KSM-T2`/`KSM-T3`）**：
  - EROFS 属性掩码审计仅对 `statfs().f_type == EROFS_SUPER_MAGIC_V1` 分区启用（去除 VFS 通用位 `STATX_ATTR_MOUNT_ROOT 0x2000` 后核验 `(stx_attributes_mask & 0x100874) == 0x14`、`STATX_ATTR_IMMUTABLE`、`!STATX_BTIME` 与不可被 `utimensat`/`touch` 伪造的 `st_ctim`）；
  - **`KSM-T2` / `KSM-T3`（EROFS + EXT4 全覆盖）**：在常规配额遍历基础上追加非限流 13 个高频只读热点文件扫描（`hb_walk_ro_hotspots`），依据 `statfs()` 物理上限（EROFS `f_blocks * f_bsize / 16`、EXT4 `f_files`）检测落入 `[0xC0000000, 0xFFFFFF00)` 高位区间的合成 `ino`（覆盖 Kasumi API 19 与 NoMount），并捕获纯虚拟目录 `llistxattr == 0 && lgetxattr("security.selinux") > 0` 的属性枚举自相矛盾。
- **`C2`（隔离 `fork()` 子进程 `mmap` 四维互证 + `faccessat(W_OK)`）**：在一次性子进程内对抽样只读文件校验 `faccessat(W_OK)` 必返 `-EROFS`（而非重定向至可写分区时的 `-EACCES`）、`mmap(PROT_READ)` 后子进程 `/proc/self/maps` `(dev, ino, path)` 与 `mincore` 一致性、`fstatfs` 及 `security.selinux` 双路径一致（放行三星 `security.five`/`proca`）。
- **`C3+`（纯 EROFS/EXT4 `getdents64` 物理格式不变量 + `V1` 字节记账 + `statx(-ENOENT)` + `O_PATH` `d_path`）**：在非叠加纯 EROFS 目录上核验 `d_off` 上界与高位签名（`0x686D`/`0x6E6D`/`0x1000000000000000ULL`）、严格 ASCII 字节字典序、`st_nlink == 2 + subdirs`（扩展覆盖只读 EXT4 目录）、`d_ino == stx_ino`、`O_PATH` `d_path` 反查；`V1` O(1) 内存 EROFS 目录字节记账不变量（`I1` 终偏移 `== st_size`、`I2` 块内严格 `+12` 步进与跨块首偏移归零、`I3` 非块对齐尾块 `12*n + Σlen(name) == tail_len` 字节闭合，可抗 `st_nlink`/`st_size` 伪造）、**不可变只读 EROFS 上 `getdents64` 已列出但 `statx(AT_SYMLINK_NOFOLLOW)` 返回 `-ENOENT` 的裂脑异常**，以及绕过 `subdirs[32]` 截断的高危只读目录定点核验（含 SAR 合并分区 `/system_ext/app` 兜底，并输出 `soterAppDirAnom` 供 `A11` 联合反隐藏）。
- **`C4`（`renameat2` 跨 `vfsmount` 预言机 + `tmpfs` 骨架）**：利用 Android 13–18 `Seccomp=2` 白名单放行的 `__NR_renameat2 (276)` 对只读父子目录构造零副作用挑衅（原生同 `vfsmount` 恒返 `-EROFS`，隐身子挂载返回 `-EXDEV`，未设只读返回 `-ENOENT`），并检查 `tmpfs` 骨架目录与外部存储 `Android/{data,obb}` `tmpfs` 隔离（豁免 GrapheneOS/CalyxOS）。
- **`C5` & `C6+`（挂载矩阵、OEM 只读 `overlay` 白名单、全局残痕与 Zygote 映射↔磁盘首页校验 — `KSM-T5`）**：
  - 合法 OEM `overlay` 四条件结构白名单：`ro` + 无 `upperdir/workdir` + 全部 `lowerdir` 锚定只读系统/OEM 前缀 + 无 `/data/`/`/cache/`/`/debug_ramdisk`；
  - 独立分次调用 `statx(STATX_MNT_ID)`（32 位对照 `mountinfo`）与 `statx(STATX_MNT_ID_UNIQUE)`（Linux 6.8+ 64 位唯一 ID，低版本内核按 `stx_mask` 优雅降级）；
  - `mountstats` 仅在返回 `ENOENT (2)` 时告警（Release APK `PR_SET_DUMPABLE=0` 导致的 `EACCES (13)` 视为正常）；
  - `C6+` 审计非 `/sys/kernel/debug` 路径 `debugfs`、`/proc`/`/sys` `tmpfs` 遮蔽（排除 `/sys/fs/cgroup`）、Zygote 继承 `maps` 设备分裂（修复 64 位 `major()`/`minor()`）、带不存在哨兵 `_hb_no_loop` 的 `/sys/fs/ext4/loop*` 差集、根挂载传播组，以及新增 **`KSM-T5`**：抽取至多 32 个已驻留（`mincore == 1`）零脏页的只读 Zygote VMA，经安全管道读取内存首 4KB 与重新打开磁盘路径 `pread64(0, 4096)` 逐字节比对，捕获 Kasumi/VFS 重定向在内存镜像与磁盘读路径之间的内容裂脑。
- **`C7`（`O_PATH` `/proc/self/fdinfo/<pfd>` `mnt_id`/`ino` ↔ `statx` ↔ `statfs` 三方预言机）**：
  - 复用 Phase 1 已打开的 `O_PATH` 只读文件句柄，直读独立 `fs/proc/fd.c` 路径下的 `/proc/self/fdinfo/<pfd>` 提取 `mnt_id:` 与 `ino:`，并经 `statfs("/proc/self/fd/<pfd>")` 绕过路径名 Hook 获取底层 `f_type`/`f_fsid`，与 `statx(AT_SYMLINK_NOFOLLOW)` 及父目录基线三方交叉比对，同时覆盖 EROFS 与 EXT4 分区。
- **`C8`（Kasumi 目录 `lseek` & 线性 `d_off` 穿透 `SPOOF` 预言机 — `KSM-T1`）**：
  - 针对 `Rouyashiki/Kasumi`（API 19）在 `kasumi_fop_override.c` 与 `kasumi_dir_view.c` 中对含叠加规则的目录无条件接管 `llseek` / `iterate_shared`（**即使调用方处于 `KASUMI_POLICY_SCOPE_SPOOF` 伪装域仍照常生效**）：
  - 对 20+ 个高频只读系统目录执行三项硬不变量核验：① 连续 3 次 `lseek(dirfd, 0, SEEK_END)` 是否呈非幂等递增 `1, 2, 3`（原生 EROFS/EXT4 幂等返 `INT_MAX`/固定目录大小）；② 新鲜 `dirfd` 执行 `lseek(dirfd, 12, SEEK_SET)` 是否因未初始化游标返回 `-EINVAL`；③ 纯 EROFS/EXT4 目录 `getdents64` 前 4 项 `d_off` 是否呈现反物理的严格线性 `+1`（`1, 2, 3, 4`）。实机 21 个只读目录零误报。
- **`C9`（文件事件监控底层设备号与句柄异常 — `vfs_inotify_fdinfo`）**：
  - 利用 Linux `fs/notify/fdinfo.c` 直接打印 `inode->i_sb->s_dev = (major << 20) | minor`、真实 `i_ino` 与 `exportfs_encode_fh` `fhandle-bytes:` 的内核旁路特性：先建立同 Superblock 的 `fhandle-bytes` 基线，再对非符号链接只读目标（跳过 `S_ISLNK`、传入 `IN_ATTRIB | IN_DONT_FOLLOW` 并经 `O_PATH` `readlink` 排除合法 OEM 只读 `overlay`）注册 `inotify_add_watch`，校验 `sdev == (stx_dev_major << 20) | stx_dev_minor`、`ino == stx_ino`、非 `[0xC0000000, 0xFFFFFF00)` 合成号、无 `fhandle-bytes:` 异常缺失及非 `-EOPNOTSUPP`。

### 域 D：内核根基、SELinux 与 ABI 底座（`D1–D6`）

- **`D1 / D2`（`AppZygote` `selinuxfs` 位掩码与三进程挂载差分）**：合法声明 `android:useAppZygote="true"` 在 `ZygotePreload.doPreload()`（`u:r:app_zygote:s0`）中读取 `/sys/fs/selinux/access` 精确权限掩码（排除原生 `user` 构建空 `(type su)` 的 `0x4` 基线）与 `/sys/fs/selinux/status` `-EIO`/`VmFlags` ABI，并由 `IsolatedProcess`（`u:r:isolated_app:s0`）回传三进程只读挂载哈希差分。
- **`D3`（`/dev/__properties__/property_info` 域差集与安全 `ro.*` `serial`）**：解析二进制 `PropertyInfoArea`（校验 `minimum_supported_version <= 1` 向前防御 Android 18）并与磁盘只读 `*_property_contexts` 求差集；枚举 12 项 bootloader/cmdline 不可变安全 `ro.*` 的 `(serial >> 1) & 0x7fffU`（剥离 `kLongFlag` 并排除 OEM 多分区 `build.prop` 合法覆盖）。
- **`D4`（`auxv` `AT_ENTRY` + `[vdso]` `.note.Linux` + `MIDR_EL1`）**：核验 `getauxval(AT_ENTRY)`、`/proc/self/auxv` 与主可执行文件 `base + e_entry` 三源一致；解析 `[vdso]` 二进制 `LINUX_VERSION_CODE` 对照 `uname()`；隔离子进程读取 EL0 `MRS MIDR_EL1` 对照 `/proc/cpuinfo`。
- **`D1A / D2S / D5`（可抛弃 `fork()` ABI 预言机、SELinux 强制态与 `__NR_truncate` 双模）**：所有可能触发 `SIGSYS` 或页表扰动的边界挑衅均运行在 `g_pg` 动态对齐的一次性 `fork()` 子进程中；`D5` 按内核 `< 6.7` / `>= 6.7` 区分懒分配页 `mincore 0→1` 与 32MB 已驻留冷页 3 轮交错采样。

- **`D1 / D2 / D2S / D3 / C5`（针对 KernelSU 越狱模式 `late-load` 与 `selinux_hide` 的 `J1–J5` 增强）**：
  - **`J1` (`D2S`)**：改用 `openat(O_RDONLY)` 探测 DAC 世界可读（`0644`/`0444`）但 SELinux 强禁的 `/sys/fs/selinux/{enforce,status,policyvers}`，彻底修复原 DAC 掩盖 Permissive 的盲区；
  - **`J2` (`D1`)**：在 `AppZygote` 中校验 `/sys/fs/selinux/access` 第 5 字段 `avd.seqno == status.policyload`（含 `avd.seqno >= 4 && status.policyload == 0` 的内核静默热修脱节，已在 OPPO `PLN110` 越狱模式实测 `seq=16 vs rdPl=0` 验证）、`/sys/fs/selinux/enforce` 对齐、`fstatfs == SELINUX_MAGIC`、`st_size == 0`、`pread64(off=4)` 偏移行为及 `mmap(RW) == EACCES`；
  - **`J3` (`D3+`)**：升级为在 `__system_property_foreach()` 之后重扫实时 `/proc/self/maps`，覆盖全部 150+ 个可读 `prop_area`，通过安全复制审计空叶墓碑（`resetprop --delete`）、`ro.boot.selinux=permissive` 与叶子安全 `ro.boot.*` 的 bump-allocator 物理偏移单调性；
  - **`J4` / `KSM-T6` (`D2+`)**：补齐主进程 `10xxx` ↔ `AppZygote 90xxx` ↔ `Isolated 99xxx` 三进程只读挂载哈希闭环与轻量 EROFS/`renameat2`，并在 **`KSM-T6` 三进程只读视野指纹差分**中覆盖 6 个系统只读目录（含 `/system_ext/app`）与 9 个热点文件（含 `/system_ext/app/SoterService/SoterService.apk`，严格过滤 `-EACCES`，输出 `soterScopeSplit` 联合反制按 UID/进程域隐藏）；
  - **`J5` (`C5`)**：在 Linux 6.8+ 上以 `/data` 的 `STATX_MNT_ID_UNIQUE` 为时间基线检测核心 5 大只读分区的后置挂载倒置，并扩充 HyperOS 4 `/mnt/vendor/mi_product/` 只读白名单；
  - **`J6 / J7` (`D6`, `ksu_jailbreak_chronometer`)**：专攻 KernelSU `v3.3.1+` `selinux_hide`（影子备份 `policydb` + `fake_status`）与 `soft_restart_fix`（PID 回绕）组合隐身：通过 raw `newfstatat` 检测 `/sys/fs/selinux/enforce` VFS `i_mtime` 相对 `class`/`booleans`/`policy` 与 `boot_epoch` 的越狱时间断层（`J6`），联合 Bionic `prop_area` 审计 `init.svc.zygote`（`cnt >= 3`）+ `init.svc.surfaceflinger`（`cnt >= 3`）+ `sys.boot_completed`（`cnt >= 1`）相对未重启核心服务（`statsd`/`tombstoned` `cnt == 0`）的软重启代际指纹（`J7`）。

---

## 三、明确剔除的不可靠 / 不可达方案

为守住 Android 13–18 无 Root 沙盒零崩溃与低误报底线，以下方案经源码核验与实机测试后已明确不纳入：
- `openat2 (#437)`、`statmount (#457)`、`listmount (#458)`、`lsm_set_self_attr (#460)`、`add_key`/`keyctl`、`name_to_handle_at`（Zygote `Seccomp=2` 拦截触发 `SIGSYS`）；
- 普通 `untrusted_app` 主进程直读 `/sys/fs/selinux/status`、`/proc/version`、`/proc/keys`、`/proc/modules`、`/proc/net/unix`、`/data/adb/*`（SELinux 强制 `EACCES`）；
- 全局无定向时间侧信道微基准、`uname` 强制含 `-ab`、`st_blocks == 0` 单点判据（EROFS `ztailpacking` 合法可为 0）、`first_api_level >= 34 && FACTORY` 单点判据（CN-ROM/离线机合法回退 Factory）以及脆弱包名/路径黑名单。
