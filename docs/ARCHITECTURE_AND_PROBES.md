# Honeypot Detector v2.6 架构设计、蜜罐探针原理与兼容性详解

**简体中文** · [English](ARCHITECTURE_AND_PROBES.en.md) · [繁體中文](ARCHITECTURE_AND_PROBES.zh-TW.md) · [日本語](ARCHITECTURE_AND_PROBES.ja.md)

> **声明**：本项目及其全部设计文档与实现均由 **Gemini Neon** 生成，**仅供参考与安全研究学习，不代表任何检测能力**。
>
> **阅读说明**：本文档中的每一项检测都以 App 内显示的**中性检测项名称 + 展示标识**为标题，按「检测思路 → 关键校验 → 兼容与降级」的顺序说明。检测只描述系统原生行为中不应出现的矛盾，不针对、也不点名任何具体工具。

---

## 一、自污染分析与 6 阶段执行流水线

在无 Root 的普通应用沙盒里，如果多个检测随意混跑，会产生严重的**自污染（Self-Pollution）**：

1. 先执行 `fork()` 或对磁盘 `.so` 做 `mmap(PROT_READ)`，会扰动父进程页表、`smaps` 写时复制计数与内存映射布局，污染后续内存类检测；
2. 在主进程内主动 `dlopen()` 会永久改变链接器的已加载列表、`[anon:linker_alloc]` 空闲链表与脏页；带界面的进程中 Compose / Skia / Vulkan 也会提前占用链接器槽位；
3. 对自身 UID 调用 `setpriority(PRIO_USER, my_uid, +10)` 会永久降低本进程调度优先级（改传 `-20` 可在 `find_user()` 之后因权限不足返回 `-EACCES`，达到零副作用的等效观测）；
4. 并发 `Signature.initSign()` 的硬件槽位压测若先于常规密钥证明运行，会触发安全芯片 LRU 驱逐，干扰正常密钥操作。

因此 `v2.6.5` 在零 STL C++20 原生引擎 [hb_engine.cpp](../native-core/src/hb_engine.cpp)、[hb_snapshot.cpp](../native-core/src/hb_snapshot.cpp)、跨架构系统调用层 [hb_arch_syscall.hpp](../native-core/src/hb_arch_syscall.hpp) 与 [HoneypotViewModel.kt](../app/src/main/java/com/scdetector/app/HoneypotViewModel.kt) 中强制实施以下拓扑序（兼容 `arm64-v8a` / `armeabi-v7a` / `x86_64`，零 `libc++`/`__cxa_atexit` 自污染）：Phase 0–1 先冻结现场，再由 `HoneypotViewModel` 带独立超时看门狗并发扇出各 Binder / 隔离进程引擎；同时对全部 `fork()` 子进程施加 `WNOHANG`/`SIGKILL` 硬超时，对 Phase 2A 直连密钥并行重叠并在系统 RKP 网络超时回退时自动启用已验证硬件 `setAttestKeyAlias` 加速。

| 阶段 | 模式 | 执行内容与隔离机制 | 消费的检测项 |
| :--- | :--- | :--- | :--- |
| **Phase 0a** | 归拢式 | 全部走 ARM64 直接系统调用（`svc #0`，绕过用户态 `libc` 拦截），最先冻结 `/proc/self/smaps`、`maps`、`auxv`、`mountinfo` / `mounts` / `mountstats`（记录精确 `errno`）、`/proc/self/fd`、`dl_iterate_phdr` 与 `/dev/__properties__/property_info` | `B1`, `B3`, `B4`, `B5`（跳转表 / 环境）, `B10`, `B12`, `C6`, `D3`, `D6` |
| **Phase 0b** | 归拢式 | 快照冻结后，再逐个 `mmap(PROT_READ)` 核心系统库磁盘文件比对代码段（上限 32MB，覆盖完整 `libart.so`），随即 `munmap` | `B5`（代码段） |
| **Phase 1** | 归拢式 | 复用 `mountinfo` 按只读分区配额做单次有界遍历（`getdents64` + `statx` + `statfs` + `O_PATH` `readlink` / `fdinfo` / `statfs` + `lgetxattr` / `llistxattr` + 不限流的热点文件与热点目录 + 目录 `lseek`），同时收集供 Phase 3 复用的只读样本 | `C1`, `C3`, `C5`, `C7`, `C8` |
| **Phase 2** | 归拢式 | 一次生成标准密钥矩阵（TEE EC×2 / RSA-2048 / StrongBox EC / 证明密钥 / 设备属性 / 哨兵密钥），并执行只读的运行时、包管理与设置审计（吊销列表与 VINTF 进程级缓存） | `A1`, `A2`, `A3`, `A7`, `A8`, `B7`, `B8`, `B8A` |
| **Phase 3** | 分段式 | 低副作用单点检测：`A4`（原生密钥库接口）、`B11`（编译守护抽象套接字）、`C2`（一次性子进程零 `malloc` 映射 + 写权限）、`C4`（`renameat2`）、`C9`（文件事件监控底层设备号 / 节点 / 句柄）、`B6`（`setpriority(-20)` + 主动上下文切换锁步 + 锚点 UID）、`D2S`（安全强制模式） | `A4`, `B11`, `C2`, `C4`, `C9`, `B6`, `D2S` |
| **Phase 4** | 分段式 | 高副作用强隔离：密钥检测严格串行 `A6 → A5 → A9 → A10`（`finally` 中排空全部操作句柄并删除临时别名）；`D4`（绑核读 `MIDR_EL1`）、`D1A`（`PROT_NONE` 哨兵页 + `SIGSYS`）、`D5`（32MB 冷页 + 负长度截断，零 `malloc`）、`B14`（绑 `CPU 0` 的 4 对 ABBA 采样 + 64 次标定与 1.5s 硬超时）各自运行于独立的一次性 `fork()` 子进程 | `A6`, `A5`, `A9`, `A10`, `D4`, `D1A`, `D5`, `B14` |
| **Phase 5** | 分段式 | 跨进程隔离与异步通道（后台线程 IPC，不阻塞主线程）：`A11` 在主进程与隔离进程双视角执行；`B2` 在短命无界面进程 `:probe_b2` 中执行；`B15` 在名称等长（46 字节）的极早无界面进程中执行；`B16` 异步执行安装会话存在性与侧载记录闭环；`B18` 与 `B16` 并发采集 5 路跨服务可见性与配置账本（`B17` 严格等待 `B8`/`B16`/`B18` 采样结束后执行以避免 PMS 锁竞争，再将 `B17` 时序命中回喂 `B18` 做联合提权）；`B9` / `B13` / `D1` / `D2` 在系统合法的隔离孵化器（`u:r:app_zygote:s0`）与隔离进程（`u:r:isolated_app:s0`）中执行 | `A11`, `B2`, `B9`, `B13`, `B15`, `B16`, `B17`, `B18`, `D1`, `D2` |

---

## 二、4 大技术域检测原理详解

### 域 A：硬件证明与密钥链（14 项）

- **`A1` 证明密钥双引擎一致性与跨级隔离（`att_attest_key_split`）**
  - 检测思路：部分软件模拟方案在生成普通密钥时会透传真实硬件再重签证书，但面对证明密钥（`PURPOSE_ATTEST_KEY`）时无法导出硬件私钥，只能切换到内置软件引擎生成父 / 子密钥，于是同一 TEE 内会出现「两套引擎」的痕迹。
  - 关键校验：对比常规密钥 `K_norm` 与经 `setAttestKeyAlias("K_attest")` 签出的 `K_child`，检查验签、`BasicConstraints(cA=true)`、`keymasterVersion` / `attestationVersion`、`RootOfTrust`、`Tag 724 (MODULE_HASH)` 字节与 `Tag 701` 层级是否完全同源；同时确认混合用途 `PURPOSE_ATTEST_KEY | PURPOSE_SIGN`（KeyMint 2+）与 TEE 跨级签发 StrongBox 子密钥均被硬件拒绝。
  - 兼容：豁免联发科 KeyMint 3.0 证明密钥证书模板省略 `cA=true` 的合法差异。
- **`A2` 硬件证书链签名与信任根校验（`att_chain_root`）**
  - 内置 2016–2026 Google 官方硬件根证书 DER SHA-256 集合（含 2025 EC P-384 `Key Attestation CA1` 与 2026 后量子根 `PQC Key Attestation CA1`）；逐级校验 `AuthorityKeyIdentifier (2.5.29.35)` 与上级 `SubjectKeyIdentifier (2.5.29.14)` 衔接。
  - 兼容：识别华为无 GMS 设备的自有根证书与小米偶发的 `-74`（证明密钥未预置）状态。
- **`A2` 多密钥矩阵与安全芯片声明一致性（`att_multikey_matrix`）**
  - 交叉核验 `PackageManager.hasSystemFeature(FEATURE_STRONGBOX_KEYSTORE, ver)`、`/vendor/etc/permissions/*strongbox*`、VINTF 清单与实际 StrongBox 可达性（允许 TEE 400 / StrongBox 300 这类跨代版本）；校验 TEE 与 StrongBox 中间证书隔离，并禁止长期（>365 天）Factory EC 中间证书跨算法签发 RSA 叶子。
  - 兼容：通过无证明的 StrongBox 活体探测，区分「国行设备未预置远程配置」与「StrongBox 损坏 / 软件降级」。
- **`A3` 硬件证明 DER 结构与扩展字段校验（`att_der_structure`）**
  - 自研严格 ASN.1 DER 解析器，核验 `AuthorizationList` 标签严格升序与最短长度编码；接受位于 `softwareEnforced`（规范）或 `hardwareEnforced` 的 32 字节 `Tag 724`；Android ≤ 15 豁免 `Tag 709`。
- **`A3` 设备属性证明与物理 GPU 一致性（`att_device_props_gpu`）**
  - 主动调用 `setDevicePropertiesAttestationIncluded(true)`：返回 `-66`（设备 ID 未烧录）时降级为「不可用」；若调用**成功却不含任何 Tag 710–717** 即构成协议违背；成功时与多分区属性（`*_for_attestation` / `vendor` / `odm` / `system` / `Build`）大小写不敏感比对。
  - 通过无头 `dlopen("libvulkan.so")` 调用 `vkGetPhysicalDeviceProperties` 获取真实 GPU `vendorID`（如高通 `0x5143`）与 `deviceName`，与品牌 / 型号交叉核验。
- **`A4` 原生密钥库 AIDL 元数据与句柄单例（`att_binder_aidl`）**
  - 通过 `dlsym` 解析 `libbinder_ndk.so`，为 `IKeystoreService` / `IKeystoreSecurityLevel` 定义并关联 `AIBinder_Class`，向服务与 TEE / StrongBox 句柄发送 Stable AIDL 元事务 `getInterfaceVersion (0x00ffffff)` 与 `getInterfaceHash (0x00fffffe)`，确认三者版本与哈希同源，且连续两次 `getSecurityLevel(TEE)` 返回同一单例句柄。
- **`A5` 强安全芯片算法禁区与硬件约束（`att_strongbox_limits`）**
  - 在 `A6` 之后请求 StrongBox 规范禁止的算法（RSA-4096 / X25519 必须拒绝，EC P-384 作为启发式校验），全部临时密钥别名在 `finally` 中清理释放。
- **`A6` 密钥证明协议边界与单次使用约束（`att_keymint_bounds`）**
  - 测试 `0B` / `128B` / `129B` 挑战值精确边界（KeyMint ≥ 100 门控）、`setMaxUsageCount(1)` 硬件防复用、`X25519`（`PURPOSE_AGREE_KEY` 不得置 `digitalSignature`）与 `ORIGIN_IMPORTED` 导入边界。
- **`A7` 信任根摘要与同源安全补丁一致性（`att_rot_vbmeta`）**
  - 只在同一分区内核对 `osPatchLevel` / `bootPatchLevel` / `vendorPatchLevel`（绝不跨分区互比，规避厂商分区 1–6 个月的合法滞后），并比对信任根中的启动密钥 / 摘要与 `ro.boot.*` 属性的双向一致性、`vbk == vbh` 碰撞与熵值。
  - **时间因果律**：证书补丁级别超前 `max(ro.build.date.utc, ro.vendor.build.date.utc)` 超过 90 天时判为 Tier 2（属性与证书联手伪造「未来补丁」）。
  - **属性残痕**：`sys.usb.adb.disabled` 仅由空白字符组成（单个空格 `0x20`）时判为 Tier 1，这是属性改写脚本留下的典型残痕。
- **`A7` 持久化哨兵密钥链不可变性监测（`att_sentinel_immutability`）**
  - 首次运行生成持久密钥 `hb_sentinel_v2` 并记录证书链 SHA-256，后续每次会话比对并实时验签，检测既有硬件密钥证书链被静默替换。
- **`A8` 远程配置、证书吊销与启动态判别（`att_rkp_crl_egreen`）**
  - 零依赖 RFC 8949 CBOR 解码器解析远程密钥配置证书中的 `ProvisioningInfo (OID 1.3.6.1.4.1.11129.2.1.30)`（`attested_entity`、`vb_state`、`certs_issued`、`is_lost_device`），识别「复用真机远程配置中间证书重签叶子」。
  - 内置 1,828 条 Google 官方离线吊销快照（`assets/attestation_status_snapshot.json`），同时匹配十六进制 / 十进制序列号并遵守旧根 `f92009e853b6b045` 的非叶子过期豁免；无 VINTF 远程配置声明却出现过期短周期批次链时识别静态离线证书。
  - Android 16/17（API 36+ 且 KeyMint ≥ 400）调用 `KeyStoreManager.getSupplementaryAttestationInfo(MODULE_HASH)`，与证书 `Tag 724` 逐字节比对，并解析 `SET OF Module { name, version }` 与 `/apex/apex-info-list.xml` 活跃版本交叉闭环。
  - 输出 6 态判别：`NATIVE_GREEN` / `SELF_SIGNED_YELLOW` / `NATIVE_ORANGE` / `SPOOFED_GREEN (eGreen)` / `FORCED_OR_SPLIT_ORANGE (fOrange)` / `FAILED_RED`。
- **`A9` 密钥库操作句柄生命周期与异常链一致性（`att_binder_lifecycle`）**
  - 经进程级共享的 `libbinder_ndk` 类定义直连 `IKeystoreService/default` 与 TEE 安全级别，在 `A8` 之前运行以联动启动态判别：
  - **合成操作句柄（Tier 1）**：对 EC-P256 操作执行 `abort()` 后再次 `finish()`；原生实现恒返回带完整调用栈的非空错误信息，合成代理则返回空消息体的 `EX_SERVICE_SPECIFIC(-28)`（`psz <= 24 B`）。
  - **异源错误格式（Tier 1）**：对不存在的别名、签名句柄 `updateAad()`、`importWrappedKey(blob=null)` 与 256 字节超长挑衅等触发协议错误，捕获 AOSP Android 12–18 历史上从未出现的源码路径（如 `keystore2/src/db.rs`）与脱敏格式（如 `alias_present=... blob_present=...`）；已剔除 Android 16/17 原生的 `Update failed for AppUid(...)`。
  - **仅限早期启动密钥（Tier 1）**：按 VTS 规范创建带 `TAG_EARLY_BOOT_ONLY (0x70000131)` 的密钥后调用 `createOperation()`，原生硬件必返 `EX_SERVICE_SPECIFIC(-73 EARLY_BOOT_ENDED)`。
  - **加密延迟地板（Tier 2）**：直连 15 次 16 字节 `AES-128-GCM update()`，以 5 次 `getInterfaceVersion()` 的无 TA Binder 往返耗时归一化，识别人工注入的固定延迟区间。
  - **高通槽位差分（Tier 2）**：仅在确认高通 GPU 且 KeyMint 版本为 100 时执行 17 / 35 阶梯并发槽位与 `TAG_MIN_SECONDS_BETWEEN_OPS` 校验。
- **`A10` 密钥特征闭环与包装导入差分（`att_char_wrap_diff`）**
  - **`H1` / `H1b`**：直调 `IKeystoreService.getKeyEntry()` 解析底层硬件特征数组，与证书 `hardwareEnforced` 扩展及 EC / AES 特征交叉比对，捕获「只改证书、不改底层」的分裂。
  - **`H3a`**：按 CTS `SecureKeyWrapper` 规范构造包装密钥做 `importWrappedKey` 差分；**`H4a`**：比较直签密钥与证明密钥派生密钥在 `setMaxUsageCount(1)` 上的约束一致性。
- **`A11` 生物认证硬件密钥协议与边界校验（`biometric_key_protocol`）**
  - 离线集成官方 `Tencent/soter`（`:soter-core`，BSD-3-Clause；编译期 `:soter-stubs` 兼容 API 37+），覆盖华为 / 荣耀证书模式、Treble 前与 Treble 三种实现；未集成 SOTER 的 ROM 安全降级为「不可用」。
  - **`S1` / `S1b`**：纯 `BigInteger` RSASSA-PSS 离线验签，识别公开软件参考根、全零签名、固定占位公钥、已知公共中继设备标识、全零 `cpu_id` 与非正 `counter`。
  - **`S2`**：未弹出生物认证即 `initSigh → finishSign`；按固定优先级全量解析 VINTF SOTER HAL 家族（含 `vendor.xiaomi.hardware.soterservice`），结合 AuthKey RSASSA-PSS 验签与 challenge / UID 校验做协议级分类——高通 QSEE 原厂会直接拒绝（`-26`），联发科 Trustonic Kinibi 原厂签发零指纹标识（`fid='0'`），联发科豆荚 `ut_TEE` 等非高通原厂 TEE 可签发带真实缓存数值 `fid` 的合法回执（`STOCK_UNAUTH_CACHED_FID`），均判为正常；而高通平台未认证出签（无论空或非零 `fid`）、双向 HAL 与 `tee_n` 矛盾（如高通 HAL 却声称 `ut_TEE` 或非高通 HAL 声称 `QSEE`）、通用占位传感器名或验签 / challenge / UID 失败均判为伪造。
  - **`S3a` / `S3b`**：截断参数触发的裸 `IllegalArgumentException(msg=null)` 与尾随别名解析分叉。
  - **`S4`**：`ASK` / `AuthKey` / `getDeviceId()` 三端 `cpu_id` 闭环，以及主进程与隔离进程跨 UID 一致性；自动归一化 16 字节二进制与「ASCII 十六进制串 + 尾部 `\0`」两种设备标识编码。
  - **`S5` / `S6` / `S7`**：调用者 UID 回显、AuthKey←ASK 签名链，以及「服务已绑定存活 ↔ 包管理器可见 ↔ `Os.lstat` 路径存在」的可见性闭环。
  - **`S8`**：安全环境（TA）存活判定——`ASK` 导出失败、`initSigh` 失败，或 `initSigh` 未成功且 `getDeviceId()` 返回明确负值错误码时判为 `KEY_OR_TA_DAMAGED`；旧接口返回空值（如小米 `ISoterService v2`）不计入。
  - **`S9` / `S10a` / `S10b` / `S11a–S11d`**：官方 SDK 与原始 Binder 交叉核验；经 Bionic `prop_area` 审计底层 HAL 服务状态与异常高频重启（Android 14+ 不可读时静默降级）；服务未绑定时审计用户冻结（`DISABLED_USER`）、禁用、未安装与只读磁盘 APK 直读。
  - **联合反隐藏**：当本项单独看是「不支持」，但 `C3`（只读系统 `app` 目录出现隐藏空洞）、`C5`（系统 `app` / SOTER 路径出现遮蔽挂载）、`D2`（三进程对 `/system_ext/app`、`/product/app` 或 `SoterService.apk` 视野分裂）或 `B16`/`B18`（安装会话或跨服务进程/权限通道证实 `SoterService` 已安装）任一成立时，升级为 Tier 1 `DETECTED (+70)`（`FROZEN_OR_HIDDEN`），并标记硬件密钥证明与 SOTER 之间的信任根分裂。

### 域 B：运行时、进程空间与系统服务（24 项）

- **`B1` 核心共享库脏页、RELRO 与 BTI 完整性（`elf_smaps_relro_bti`）**
  - 只针对 6 个 Zygote 预加载核心库（`app_process64`、`libc.so`、`libandroid_runtime.so`、`libart.so`、`libbinder.so`、`linker64`），核验 `r-xp` 段 `Private_Dirty == 0 && Shared_Dirty == 0 && Anonymous == 0`、精确 `PT_GNU_RELRO` 区间零私有脏页，以及 ARMv9 BTI `PT_NOTE` 与 `VmFlags: bt` 一致。
  - 同时扫描全部已加载 ELF 的 RELRO 区被匿名化、并伴随同 inode 孤立 `---p` 影子备份映射的对称特征（排除 16KB 兼容库与多命名空间的合法间隔）。
- **`B2` 隔离进程链接器槽位分配与匿名页校验（`isolated_linker_alloc`）**
  - 在不含 Compose / Skia / GPU 的短命进程中记录 `dl_iterate_phdr` 与 `solist` 基线，再依次 `dlopen` 两个纯 C 16KB 对齐空库，观察计数器一致性、LIFO 历史槽位回弹与无 GPU 环境下的匿名可执行页。
- **`B3` 进程退出回调表指针合法性与重压实代数（`bionic_atexit_audit`）**
  - 遍历 `[anon:atexit handlers]` 全部 24 字节 `{fn, arg, dso}` 条目，剥离 PAC / TBI / MTE 高位标签后校验 `fn` 落在已登记 `.so` 的 `r-xp` 段、`dso` 落在已登记 ELF 的 `PT_LOAD` 区间；并解析 `libc.so` 中 `_ZL7g_array`（含 LTO 拆分符号）按 `页大小 / 24` 核验 `recompact()` 数学规律。
- **`B4` 内存映射与链接器闭环及隐身镜像审计（`vma_linker_closure`）**
  - 真实 ART JIT 可执行映射必须是 `MAP_SHARED`（`r-xs`）并与同 inode 的 `/memfd:jit*` 成对出现（或 Android 13 的 `[anon:dalvik-jit-code-cache]`），据此识别伪装的 JIT 缓存与 `"/jit-cache"` 幻影路径。
  - 识别未登记的 `\x7fELF`（校验 `EM_AARCH64`）、抹头匿名 ELF 三段聚类、带特殊标签的匿名 TLS 分配页与无名结构页、未加载库上的 `mlock` 跳板页（`VmFlags: lo`）以及 4 页脏 `---p` 故障陷阱映射；全部采用 `mincore()` + 安全管道读内存（零 RSS 膨胀、无 MTE 崩溃），加载 GPU / WebView 时对无特征的纯匿名可执行页降级防误报。
- **`B5` 核心共享库代码段磁盘与内存一致性（`core_elf_text_audit`）**：Phase 0b 将核心库 `.text`（上限 32MB）与磁盘逐字节比对。
- **`B5` 全量符号跳转表与全局偏移表归属审计（`full_elf_got_audit`）**：审计至多 2,048 个库的 `DT_RELA`/`DT_REL` `JUMP_SLOT` 与 `GLOB_DAT`（`STT_FUNC`，覆盖 `-fno-plt` 与 ARM64/ARM32/x86_64），并以 `dladdr` 校验关键系统调用包装符号的函数入口。
- **`B5` 进程句柄、匿名内存文件与套接字环境（`proc_fd_memfd_env`）**：`fcntl(F_GET_SEALS)` 检查只读密封的非 JIT `memfd`、非 `/dev/socket/` 的 `SO_PEERCRED uid == 0` 套接字（Tier 2），并核验内核匿名驱动句柄及 `readlink` 指向真实路径却 `fstatfs == ANON_INODE_FS_MAGIC`（伴字符设备 `st_rdev == 0` / 异常安全上下文）的匿名包装句柄（Tier 1）。
- **`B6` 用户进程优先级系统调用双向一致性（`user_prio_consistency`）**
  - 采用无降权的 `setpriority(PRIO_USER, u, -20)` 与当前用户空间（`uid / 100000`）感知窗口，比对查询 / 设置的双向结果（含瞬态 `lmkd` 抖动单次复核）。
  - **主动上下文切换锁步**：原生 `getpriority` / `setpriority` 只持有非睡眠读锁，连续 32 次调用的 `/proc/thread-self/status` `voluntary_ctxt_switches` 增量为 `0`；而 `SECCOMP_RET_USER_NOTIF` 必经 `wait_for_completion_interruptible()` 调度睡眠，32 次调用会精确产生 `>= 28` 次切换（实机 `32/32` 对照 `getpid` 的 `0/0`，2 轮均成立）。即使拦截方同时同步处理 `setpriority`、或隐藏列表为空，也能检出。
- **`B6` 核心存活系统锚点 UID 优先级查询（`live_anchor_prio`）**：对零权限即可确认存活的 `MediaProvider`、默认桌面、`system_server` 等锚点 UID 查询优先级，确认未被选择性隐藏。
- **`B7` 系统调试设置一致性与安装来源签名闭环（`debug_settings_install_src`）**
  - 交叉校验 `Settings.Global.ADB_ENABLED`（`call` 与 `query` 两条通道）、Bionic 共享内存中的 `init.svc.adbd` 与粘性 `USB_STATE` 广播（`RECEIVER_NOT_EXPORTED`，兼容 Android 14+），以及只读系统包与自身 `InstallSourceInfo` 签名闭环。
  - 兼容：Android 17 / API 37+ 原生将 `ADB_ENABLED` 脱敏为 `0` 时自动跳过跨通道比对；兼容 `adb install` 的空签名来源。
- **`B8` 多系统服务包可见性与列表单调性（`multiservice_pkg_matrix`）**：核验包管理器内部等价类、`IWebViewUpdateService` 反查、桌面 / 媒体 / 输入法 / 无障碍等跨服务可见性，以及核心系统 UID 锚点。
- **`B8A` 运行时核心方法标记与构造器完整性（`runtime_method_ctor`）**：检查框架纯 Java 方法的 `Modifier.isNative` 是否被翻转，以及 `Resources()` / `TypedArray(Resources)` 构造器访问级别是否被改为 `PROTECTED`。
- **`B8A` 系统服务 Binder 与管理器代理完整性（`service_binder_proxy`）**：沿 OEM `PackageManager` 完整父类链定位 `mPM`，并检查 `ActivityThread.sPackageManager` 代理类是否仍为系统原生类。
- **`B8A` 类加载器链与反射调用栈完整性（`classloader_stack_audit`）**：审计类加载器层级与调用栈中的外来模块。
- **`B9` 全局 SELinux 策略类型与越权规则审计（`sepolicy_neverallow_audit`）**
  - 在隔离孵化器（`u:r:app_zygote:s0`）中动态解析 `/sys/fs/selinux/class/*/index` 与 `perms/*`（零硬编码，Android 13–18 通用），通过 `/sys/fs/selinux/context` 存在性探测识别非原厂注入的专属文件类型。
  - 检查违反 AOSP CTS `neverallow` 的全局越权边：`system_server:self execmem`、`system_server → apk_data_file:file execute`、`zygote:self sys_chroot` 同时 `nsfs:file {open, read}`；排除原厂为 ART JIT 合法授予的 `zygote:self execmem`。
- **`B10` 控制流完整性影子页零残影校验（`cfi_shadow_integrity`）**：按动态页长分块调用 `mincore()`，只扫描已驻留的 `[anon:cfi shadow]` 物理页（0 字节 RSS 增量），捕获与全部 `dl_iterate_phdr()` 对象及 `[vdso]` 都无交集的永久残留 `0x0001`（`kUncheckedShadow`）颗粒——注入代码即便完整自卸载也无法抹去。
- **`B11` 编译守护抽象套接字与编译参数异常（`dex2oat_socket_audit`）**
  - 按 `dex2oat` 可执行文件的 5 维 `stat()` 字段派生 40 字节抽象套接字名，利用内核 `unix_stream_connect()` 先查表、后鉴权的顺序，以 `EACCES` 与 `ECONNREFUSED` 的差异（附阴性对照）判断是否存在异常监听；辅以 `dalvik.vm.dex2oat-flags` 与 `faccessat(W_OK)` 降级检查。
  - 降级：Android 16/17 SELinux 禁止 `stat(dex2oat_exec)` 时为「不可用」。
- **`B12` 信号处理器归属与备用信号栈闭环（`sigaction_ownership`）**：只读调用 `sigaction(sig, NULL, &old)` 查询 `SIGSEGV` / `SIGBUS` / `SIGILL` / `SIGTRAP` / `SIGABRT` 与 `sigaltstack`（约 10 µs），经 `XPACLRI` 剥离 PAC 后确认全部处理器落在已登记文件映射 `.so` 的 `PF_X` 段内，备用栈不在可执行或已删除映射中。
- **`B13` 隔离视角配置镜像与活体进程一致性（`isolated_profile_cgroup`）**
  - **活体进程组 ↔ 优先级**：在隔离孵化器中直接读取 `uid_<U>/cgroup.events` 的内核原子标识 `"populated 1"`（不使用会被卸载残留空目录误导的 `st_nlink`），自身锚点必须可读；对活体 UID 查询 `getpriority` 返回 `-ESRCH` 且 5ms 后复核仍成立才计数，并要求同级仍有可见 UID（`prioVisibleOther > 0`），从而把「按应用选择性隐藏」与「全局阻断」（由 `B6` 负责）严格分开。
  - **配置镜像 ↔ 数据目录**：在隔离进程中确认 `/data/misc/profiles/cur` 未被 `appDataIsolation` `tmpfs` 遮蔽后，比对 `/data/misc/profiles/{cur,ref}/<pkg>` 与 `/data/user{,_de}/<pkg>` 的存在性差异。
  - 降级：SELinux 无 `cgroup_v2:file read` 或 Android 18 收紧时为「不可用」。
- **`B14` 用户优先级查询跨阈值响应阶跃异常（`prio_threshold_step`，Tier 2）**：在一次性零 `malloc` 子进程中绑 `CPU 0`，先确认 `otherAppVisible >= 2`，再做 64 次延迟标定（单次 `> 8 µs` 即退出）并设置 1.5 秒硬超时；对 5 个验证不存在的 UID 做 3 轮 4 对对称 ABBA 采样——两组阴性对照（`8998→9998`、`19997→19998`）须平坦，两组跨 10000 边界对照须呈 `>= +8ns` 且 `>= +5%` 的正向阶跃、信噪比 `>= 3.5×`、3/3 轮稳定。
- **`B15` 进程早期读写记账与通道自检（`early_io_accounting`，Tier 2）**
  - 基于 Linux `task_io_accounting`（`copy_process()` 清零、只增不减、用户态不可抹除），在 `HbAppComponentFactory.instantiateClassLoader()`（早于所有 `ContentProvider` 与 `Application.onCreate`）采样；Release 包采样瞬间临时 `prctl(PR_SET_DUMPABLE, 1)` 并立即还原以读取 `/proc/self/task/<pid>/io`。
  - 三层判据：① 纯 `ioctl` Binder 调用零增量自校准；② 内核 `signal->ioac` 已退出线程守恒差；③ 名称等长（46/46 字节）普通进程与隔离进程主线程的双向二进制短写密度（`dSyscr >= 5 && dSyscw >= 4 && dWriteBytes == 0`，平均每次写入 `<= 28` 字节以区别厂商 `logd` 文本日志的 40–150+ 字节），并以 2/2 轮全新 PID 冷启动复核。
- **`B16` 安装会话包存在性与侧载记录闭环审计（`pkg_installer_oracle`）**
  - **通道 1（增量安装会话校验短路）**：以 `PackageInstaller.SessionParams(MODE_INHERIT_EXISTING)` 暂存 10 字节无效内容 `"not an apk"` 到 `"base.apk"` 并 `commit`（零权限、零 `<queries>`、零安装确认弹窗）。`system_server` 异步线程以系统身份先查基包是否存在、再解析暂存文件，未安装返回 `INSTALL_FAILED_INVALID_APK (-2, Missing existing base package)`，已安装则进入解析阶段返回 `INSTALL_PARSE_FAILED_NOT_APK (-100)`。
  - **生产级自校准与防误报**：扫描前清理本 UID 残留会话；先对本 App（阳性）与两个不存在对照（阴性）做三点自校准，仅在阴性一致且阳性分化时启用批量扫描（若系统已修补则优雅降级为「不可用」）；单共享 `RECEIVER_NOT_EXPORTED` 接收器按 `sessionId` 多路复用 + 3 路有界并发 + 4.0s 硬超时；命中任意分层风险包必经近邻不存在对照复核；并通过 `com.android.settings` 校准系统包后探测 `com.tencent.soter.soterserver` 供 `A11` 四路联合反隐藏。
  - **通道 2（厂商只读侧载记录，致谢社区 Issue `#2`）**：零权限读取欧加系 `Settings.Secure.debug_package` 侧载包名列表，严格仅与分层高危/伴生包名单比对（普通侧载软件零误报；非适用机型自动忽略）。
  - **通道 3（合规深链与打包结构多信号审计）**：通过标准 `<queries>` 声明检索注册特定深链协议的应用，并要求至少两项独立结构信号（隔离孵化预加载/引导组件、内嵌原生组件组合或 `1980-01-01` 打包时间戳分叉）并存才判 Tier 1，可穿透改包名/重打包管理包且保持零误报。
- **`B17` 应用可见性时序与存储元数据联合审计（`pkg_visibility_correlator`，致谢社区 Issue `#3`）**
  - **通道 1（无缓存 Binder 微秒级时序统计）**：改用 AOSP 绕过 `PropertyInvalidatedCache` 的公开 API `getPackageUid(pkg, 0)` 与 `getNameForUid(uid)`，先核验真实跨进程 Binder 延迟基底（`>= 8 µs`）与阴性对照 `MAD` 自校准，并在 `B8`/`B16` 完成后执行消除 PMS 锁自竞争；**1A** 对 PMS 不可见高危包做 12 轮初筛 + 连续 2×40 对交错 ABBA 复核（`delta >= 6 µs`、`ratio >= 1.10`、`winRate >= 75%`、`SNR >= 3.0`）；**1B** 采样 `10000..10999` 最多 96 个活体被过滤第三方 UID 建立原生 `AppsFilter` 单峰基线，仅对极端右尾离群 UID 做 40 对 ABBA 复核（避免 Android 11+ 原生过滤误报）。
  - **通道 2（`/data/app` 文件系统元数据下界校验）**：零权限 `Os.stat("/data/app")` 兼容 Android 9–10 与 11–18 目录结构；无 `QUERY_ALL_PACKAGES` 时不对 `st_nlink - 2 > visible` 误报，仅对物理下界矛盾（`st_nlink < 3`、`st_nlink - 2 < visibleTopDirs`、`st_size == 0`）判 Tier 1。
  - **通道 3（外部存储 `Android/{data,obb}` 自校准交叉）**：动态解析用户外部存储根目录并要求双阴性对照 `ENOENT` 自校准通过；单独命中高危包定为 Tier 2（容忍卸载残留），与通道 1A 命中同一包时联合升级为 Tier 1。
- **`B18` 跨服务包可见性与系统配置账本审计（`cross_service_pkg_oracle`，致谢社区 Issue `#5` / 灵感来源 AppVis）**
  - **通道 1（AOSP 公开 SDK，Android 15 / API 35+）**：直调 `LauncherApps#getAppMarketActivityIntent(pkg, user)`，以 `null`、`fake1`、`fake2` 三点单例相等性完成零误报自校准，捕获带商店（或伪造商店）安装来源的高危包，并经 `nearMiss` 复核抓捕粗暴返 `null` 的 Hook 篡改（Tier 2 +30）。
  - **通道 2（AOSP DPMS 日历策略差分，API 34+）**：严格遵循零 Hidden API bypass 原则；依据 AOSP `DevicePolicyManagerService.java` L20229 修正阳性对照为 `android`（自身包名因 UID 相等跳过权限校验而返 `false`），在严格 `targetSdk=36` 沙盒中自动降级为 `hidden_api_restricted`。
  - **通道 3（AOSP `DeviceIdleController`）**：对返回包名仅在 `pkg in visiblePkgs` 前提下做零误报 `S_aux ⊆ S_PMS` 裂脑校验；依据 AOSP `DeviceIdleController.java` L3107 vs L3181，将孤立 `appId` 升级严格门控在 `QUERY_ALL_PACKAGES && !hasSecondaryProfiles`，杜绝无权限时的原厂 `AppsFilter` 误报。
  - **通道 4（品牌门控 OEM 只读服务）**：ColorOS/Oplus 基于实机 `oplus-framework.jar` 签名调用 `OplusPackageManager` 动态基线冻结接口、`OplusActivityManager#isProcessRunning`（实机 PLK110 穿透 HMA 检出 5/5 隐藏包并协同 `A11` 确认 SOTER 存在）及 `ISecurityPermissionService`（带多正对照兜底与防卸载残留分级）；另按品牌门控覆盖小米/HyperOS、三星/OneUI、vivo/OriginOS（含公开 `ContentResolver` 权限库 7 张表）与华为/荣耀。
  - **通道 5（41 项多品牌 Settings 与原生属性账本 + 跨通道提权）**：读取 AOSP 与多厂商 `Settings.{Secure,System,Global}` 键及 Bionic 原生属性，按严格包名边界分词精确匹配精选高危/伴生名单；账本独报维持 Tier 2 防卸载残留，若同时被 `B16` 或 `B17` Binder 时序证实为同一在机包则联合提权为 Tier 1 `DETECTED (+65)`。

### 域 C：挂载拓扑与文件系统（9 项）

- **`C1` 只读分区元数据属性与合成节点异常（`vfs_ro_metadata`）**
  - 仅对 `statfs().f_type == EROFS_SUPER_MAGIC_V1` 的分区启用 EROFS 属性审计：去除通用位 `STATX_ATTR_MOUNT_ROOT (0x2000)` 后核验 `(stx_attributes_mask & 0x100874) == 0x14`、`STATX_ATTR_IMMUTABLE`、无 `STATX_BTIME`，以及不可被 `utimensat` 伪造的 `st_ctim`。
  - 在常规配额遍历外追加 13 个不限流热点文件；依据 `statfs()` 物理上限（EROFS `f_blocks * f_bsize / 16`、EXT4 `f_files`）识别落入 `[0xC0000000, 0xFFFFFF00)` 的合成节点号；捕获 `llistxattr == 0` 却 `lgetxattr("security.selinux") > 0` 的自相矛盾虚拟目录。
- **`C2` 隔离子进程只读映射与写权限异常（`vfs_ro_mmap_w_ok`）**：在一次性子进程内对抽样只读文件校验 `faccessat(W_OK)` 必返 `-EROFS`（被重定向到可写分区时为 `-EACCES`），并比对映射后 `/proc/self/maps` 的 `(dev, ino, path)`、`mincore`、`fstatfs` 与 `security.selinux` 双路径一致（放行三星 `security.five` / `proca`）。
- **`C3` 只读目录物理布局与真实路径异常（`vfs_ro_dirent`）**
  - 在非叠加的纯 EROFS 目录上核验 `d_off` 上界与高位游标签名、严格 ASCII 字典序、`st_nlink == 2 + 子目录数`（扩展覆盖只读 EXT4）、`d_ino == stx_ino` 与 `O_PATH` 反查路径。
  - **目录字节账本**（O(1) 内存）：`I1` 终偏移 `== st_size`；`I2` 双语义校验（兼容 Linux 6.0+ 逐项 `+12` 与旧版 4.19 回移 / 5.4–5.19 块粒度 `d_off` 及跨 `getdents64` 批次偏移闭合，要求跨块首偏移归零、跨块连续且全机目录方言一致、Linux `>= 6.0` 不得退回旧语义）；`I3` 非块对齐尾块 `12 × n + Σlen(name) == tail_len`。任何目录项被过滤都会破坏账本，即使 `st_size` / `st_nlink` 被伪造也能发现。
  - 不可变只读 EROFS 上，`getdents64` 已列出的目录项若 `statx(AT_SYMLINK_NOFOLLOW)` 却返回 `-ENOENT`，即为查找路径被隐藏（SELinux 拒绝只会返回 `-EACCES`）。
  - 绕过 `subdirs[32]` 截断对高危目录定点核验（含 SAR 合并分区的 `/system_ext/app` 兜底），并输出 `soterAppDirAnom` 供 `A11` 联合判定。
- **`C4` 跨挂载点重命名边界与临时骨架目录异常（`vfs_rename_boundary`）**：利用 `Seccomp` 白名单放行的 `__NR_renameat2 (276)` 对只读父子目录做零副作用探测——同一挂载恒返 `-EROFS`，隐藏子挂载返回 `-EXDEV`（`do_renameat2` 中 `-EXDEV` 判定早于 `-EROFS`）；并检查 `tmpfs` 骨架目录与外部存储 `Android/{data,obb}` 隔离（豁免 GrapheneOS / CalyxOS）。
- **`C5` 挂载拓扑、挂载间隙与叠加挂载异常（`vfs_mount_topology`）**
  - 合法厂商只读叠加挂载需同时满足四个结构条件：`ro`、无 `upperdir/workdir`、全部 `lowerdir` 锚定只读系统 / 厂商前缀（或 HyperOS 安全相对路径）、不含 `/data/` / `/cache/` / `/debug_ramdisk`。
  - 分别查询 `statx(STATX_MNT_ID)`（32 位，对照 `mountinfo`）与 Linux 6.8+ 的 `statx(STATX_MNT_ID_UNIQUE)`（64 位单调 ID），以 `/data` 为时间基线识别核心只读分区的后置挂载；`mountstats` 仅在返回 `ENOENT` 时告警（Release 包的 `EACCES` 为正常）。
  - 记录系统 `app` 目录或 SOTER 路径上的非厂商叠加 / `tmpfs` / `/data` 绑定挂载（`soterMountAnom`）；`mnt_id` 间隔在解析 `master:<N>` 传播组并豁免厂商合法只读叠加及严格相邻传播组后仅作原始取证遥测（`holes` / `idaGapsSkipped` / `holeSample`），不单独判疑，以免疫强停冷启时的全局 `mnt_id_ida` 号池碎片。
- **`C6` 全局异常挂载残留与预加载页内容异常（`vfs_global_residue`）**：审计非 `/sys/kernel/debug` 的 `debugfs`、`/proc` 与 `/sys` 下的 `tmpfs` 遮蔽（排除 `/sys/fs/cgroup`）、Zygote 继承映射的设备分裂（64 位 `major()` / `minor()`）及只读系统 VMA 孤立设备号（懒卸载后其底层设备号从 `mountinfo` 完全消失）、带阴性哨兵的 `/sys/fs/ext4/loop*` 差集与根挂载传播组；并抽取至多 32 个已驻留、零脏页的只读 Zygote 映射，经安全管道读取内存首 4KB 与重新打开磁盘的 `pread64(0, 4096)` 逐字节比对。
- **`C7` 句柄挂载标识与文件系统元数据一致性（`vfs_fdinfo_consistency`）**：复用 Phase 1 的 `O_PATH` 句柄，读取独立实现路径 `/proc/self/fdinfo/<fd>` 的 `mnt_id` / `ino`，并经 `statfs("/proc/self/fd/<fd>")` 绕过路径名拦截获取 `f_type` / `f_fsid`，与 `statx` 及父目录基线三方比对（覆盖 EROFS 与 EXT4）。
- **`C8` 只读目录定位幂等性与游标序列异常（`vfs_dir_lseek`）**：对 20+ 个高频只读系统目录核验三项不变量——① 连续 3 次 `lseek(fd, 0, SEEK_END)` 应幂等（虚拟目录视图会返回递增的 `1, 2, 3`）；② 新打开的目录 `lseek(fd, 12, SEEK_SET)` 不应返回 `-EINVAL`；③ EROFS / EXT4 目录 `getdents64` 前 4 项 `d_off` 不应呈现反物理的线性 `1, 2, 3, 4`。这些特征即使调用方被分配到「伪装视图」作用域仍会暴露。
- **`C9` 文件事件监控底层设备号与句柄异常（`vfs_inotify_fdinfo`）**：利用内核 `fs/notify/fdinfo.c` 直接打印 `s_dev = (major << 20) | minor`、真实 `i_ino` 与 `fhandle-bytes:` 的特性，先按超级块建立 `fhandle-bytes` 基线，再对非符号链接的只读目标（`IN_ATTRIB | IN_DONT_FOLLOW`，并经 `O_PATH` 排除厂商合法叠加挂载）注册监控，校验 `sdev` / `ino` 与 `statx` 一致、无合成节点号、无 `fhandle-bytes` 缺失、无 `-EOPNOTSUPP`。

### 域 D：内核底座与安全策略（8 项）

- **`D1` 隔离孵化器安全策略与状态页一致性（`appzygote_selinux_status`）**
  - 在隔离孵化器中读取 `/sys/fs/selinux/access` 的精确权限掩码（排除原厂 `user` 构建空类型的 `0x4` 基线），并核对第 5 字段 `avd.seqno == status.policyload`（含 `avd.seqno >= 4` 而 `policyload == 0` 的静默热重载脱节）。
  - 状态页深层接口：`enforce` 与状态页对齐、`fstatfs == SELINUX_MAGIC`、`st_size == 0`、`pread64(off=4)` 偏移行为正确、`mmap` 非零偏移 / 多页必返 `-EIO`、`mmap(RW)` 与 `mprotect(RW)` 被拒绝、`VmFlags` 含 `io/pf/de/dd` 且无 `mw`——伪造的状态页难以同时满足；同步以控参方式核查次级 `selinuxfs` 写端点（无权即安全跳过），并采集 `sidtab_hash_stats` 与 `NETLINK_SELINUX` 绑定遥测。
- **`D2` 多进程只读挂载与目录视野差分异常（`tri_process_view_diff`）**：主进程（`10xxx`）、隔离孵化器（`90xxx`）与隔离进程（`99xxx`）三方比对只读挂载哈希、轻量 EROFS / `renameat2` 结果，以及 7 个只读目录（含 `/system_ext/app`、`/product/app`）的有序文件名哈希与 10 个热点文件（含两处 `SoterService.apk`）的 `statx` / `pread64` 内容哈希（严格排除 `-EACCES`），暴露按进程或按 UID 分配的不同视野，并输出 `soterScopeSplit` 供 `A11` 联合判定。
- **`D2S` 安全强制模式与策略接口访问异常（`selinux_enforcing_audit`）**：`/sys/fs/selinux/{enforce,status,policyvers}` 的 DAC 权限是世界可读，但强制模式下 SELinux 会拒绝普通应用读取；以 `openat(O_RDONLY)` 直接探测，能打开即说明处于宽容模式（修复了「DAC 拒绝掩盖 MAC 状态」的盲区）。
- **`D3` 系统属性共享内存域与只读属性篡改（`prop_area_integrity`）**：解析二进制 `PropertyInfoArea`（校验 `minimum_supported_version <= 1`）并与磁盘 `*_property_contexts` 求差集；枚举 12 项启动期不可变 `ro.*` 的写计数 `(serial >> 1) & 0x7fff`（排除多分区 `build.prop` 合法覆盖）；核查 `user` 构建下的 `ro.force.debuggable=1`、`/dev/__properties__/*` 映射 `(deleted)` / inode 替换及经冷启 RTC 校准的 `properties_serial` 相对 `property_info` `st_ctime` 滞后；在属性枚举后重扫全部 150+ 个可读 `prop_area`，检查删除留下的空叶墓碑、`ro.boot.selinux=permissive` 与安全属性的物理分配顺序单调性。
- **`D4` 进程入口锚点、内核版本与芯片标识一致（`kernel_entry_anchor`）**：核验 `getauxval(AT_ENTRY)`、`/proc/self/auxv` 与主可执行文件 `base + e_entry` 三源一致；解析 `[vdso]` 的 `.note.Linux` 版本（带边界检查）对照 `uname()`；在绑核子进程中读取 EL0 `MRS MIDR_EL1` 对照 `/proc/cpuinfo`。
- **`D1A` 内核系统调用 ABI 优先级与哨兵页校验（`kernel_abi_guard`）**：在按动态页长对齐的一次性子进程中，以 `PROT_NONE` 哨兵页与 `execveat (281)` 等调用验证内核「先取路径、后校验标志」的参数处理顺序（`getname_flags()` 先于 `do_execveat_common()`），拦截层改变顺序即暴露；并在 Seccomp 放行 `__NR_reboot` 时追加异步信号安全子进程核查是否存在异常句柄注入。
- **`D5` 负长度截断系统调用边界行为异常（`abi_truncate_boundary`）**：仅在 AArch64 内核启用（其他 ABI 自动降级为「不可用」）；对 `__NR_truncate (45)` 传入负长度——原生 `do_sys_truncate()` 在调用 `user_path()` 复制路径之前即返回 `-EINVAL`，若拦截路径提前读取用户态路径内存则会留下页访问差异。按内核 `< 6.7`（懒分配页 `mincore 0→1`，Tier 1）与 `>= 6.7`（32MB 冷页 3 轮交错计时，Tier 2）两种模式在全异步信号安全子进程中检测，全程零 `malloc`。
- **`D6` 策略节点时间戳断层与服务软重启代际（`policy_timestamp_chronometer`）**
  - 以 `newfstatat` 读取 `/sys/fs/selinux/enforce` 的 VFS 修改时间，与 `class` / `booleans` / `policy` 节点及开机时间对比，识别开机后很久才被改写的时间断层（Tier 1）。
  - 经 Bionic `prop_area` 审计 `init.svc.zygote`（`>= 3`）、`init.svc.surfaceflinger`（`>= 3`）与 `sys.boot_completed`（`>= 1`）的写入代际，联合 `crashrecovery.rescue_boot_count=0` 交叉核验并对照从未重启的 `statsd` / `tombstoned`（`== 0`），识别「仅用户空间软重启」的痕迹（独立 Tier 2，避免 GPU 看门狗导致的误报）。

---

## 三、明确剔除的不可靠 / 不可达方案

为守住 Android 13–18 无 Root 沙盒零崩溃与低误报底线，以下方案经源码核验与实机测试后明确不纳入：

- `openat2 (#437)`、`statmount (#457)`、`listmount (#458)`、`lsm_set_self_attr (#460)`、`add_key` / `keyctl`、`name_to_handle_at`（被 Zygote `Seccomp=2` 拦截并触发 `SIGSYS`）；
- 普通应用主进程直读 `/sys/fs/selinux/status`、`/proc/version`、`/proc/keys`、`/proc/modules`、`/proc/net/unix`、`/data/adb/*`（SELinux 强制 `EACCES`）；
- 无定向的全局时间侧信道微基准、要求 `uname` 必须含 `-ab`、单点 `st_blocks == 0`（EROFS `ztailpacking` 下合法为 0）、单点 `first_api_level >= 34 && FACTORY`（国行 / 离线机可合法回退 Factory），以及脆弱的包名 / 路径黑名单。
