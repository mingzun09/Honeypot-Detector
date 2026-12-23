# Honeypot Detector (`v2.0.0`)

> **重要免责与来源声明**
>
> **本项目代码、架构设计与技术文档均由 Gemini Neon 生成，仅供 Android 系统安全机制、完整性校验原理与兼容性工程研究学习参考，不代表任何正式、商业或生产级别的检测能力，亦不构成对任何设备、系统或应用运行环境的安全背书。** 请勿将本项目直接用于生产风控、合规认证或任何违反当地法律法规与平台协议的用途。

面向 **Android 13–18（API 33–38, ARM64, `u:r:untrusted_app_*`, `Seccomp=2`）** 无 Root、零特权权限沙盒的开源**蜜罐探针（Honeypot Probe）**系统完整性研究框架（包含 ARM64 原生探测核心 `native-core`、独立 CLI `hb_cli` 与 Material 3 Expressive 双语自适应深浅色 Android 应用）。

本项目围绕 **「确定性系统/内核/密码学不变量」** 展开研究，避免依赖脆弱的文件名/包名黑名单与高噪声全局计时微基准，重点探索在普通 `untrusted_app` 沙盒边界内，如何通过 **「归拢式静态快照 + 分段式隔离挑衅」** 架构降低自污染与跨机型/跨厂商误报。

---

## 一、整体架构设计

为避免探针之间互相扰动进程页表、`smaps` CoW 脏页、Bionic Linker 堆、`atexit` 回调表或硬件 KeyMint 操作槽位，`v2.0.0` 采用 **6 阶段混合执行流水线（Phase 0 → Phase 5）**，同时支持全量运行与单探针独立原始数据采集（`rawEvidence` JSON）：

```mermaid
flowchart TD
    P0["Phase 0 归拢式·零污染只读快照<br/>raw svc #0 冻结 smaps/maps/auxv/mountinfo/fd/dl_iterate_phdr/property_info<br/>随后 0b 执行核心库磁盘 .text 逐字节校验"]
    P1["Phase 1 归拢式·只读系统分区有界 VFS 遍历<br/>单次 getdents64 + statx(ALL|MNT_ID|MNT_ID_UNIQUE) + statfs + O_PATH"]
    P2["Phase 2 归拢式·标准 KeyMint 矩阵 & ART/PMS 只读审计<br/>TEE ECx2/RSA/StrongBox/AttestKey/DeviceProps/K_sentinel + ART/HMA 只读检查"]
    P3["Phase 3 分段式·中低副作用单点校验<br/>A4 Native libbinder_ndk AIDL | C2 fork() 子进程 mmap+W_OK | C4 renameat2 | B6 setpriority(-20) | D2S SELinux"]
    P4["Phase 4 分段式·高副作用强隔离<br/>A6 -> A5 串行 KeyMint 边界与 StrongBox 槽位回收 | D4/D1A/D5 各自独立 fork() 子进程"]
    P5["Phase 5 分段式·跨进程隔离对照<br/>B2 短命无 UI 进程 (:probe_b2) dlopen LIFO | D1/D2 AppZygote (u:r:app_zygote) & IsolatedProcess"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5
```

### 为什么结合「归拢式」与「分段式」？
- **归拢式（Phase 0 / 1 / 2）**：将 `/proc/self/smaps`、`/proc/self/mountinfo`、1,700+ 只读系统文件遍历以及标准 KeyMint 密钥矩阵合并为单次快照，由多个探针离线共享消费，显著提升效率并消除 TOCTOU 竞态。
- **分段式（Phase 3 / 4 / 5 + 单探针开关）**：
  - 所有改变 VMA/页表/亲和性或可能触碰 Seccomp 边界的探针（`C2`、`D1A`、`D4`、`D5`）均运行在**一次性 `fork()` 子进程**中，退出即释放全部状态，对父进程零污染；
  - 不可逆修改 Linker 状态的 `B2` 运行在**短命无 UI 独立进程 `:probe_b2`**，卸载即销毁进程，支持无限次无漂移重测；
  - 涉及 `selinuxfs` 权限差异的 `D1`/`D2` 运行在系统合法支持的 **`AppZygote`（`u:r:app_zygote:s0`）+ `IsolatedProcess`（`u:r:isolated_app:s0`）** 中。

---

## 二、4 大技术域与 26 组探针原理总览

> 完整逐项原理、内核源码依据、自污染依赖图与降级边界详见：[docs/ARCHITECTURE_AND_PROBES.md](docs/ARCHITECTURE_AND_PROBES.md)。

| 编号 | 探针 ID | 所属阶段 / 隔离 | 核心检测原理与系统不变量 |
| :--- | :--- | :--- | :--- |
| **A1** | `att_attest_key_split` | P2 / 归拢 | `PURPOSE_ATTEST_KEY` + `setAttestKeyAlias` 同 TEE 双引擎一致性校验（`K_norm` vs `K_child` `RootOfTrust`、`Tag 724`、`Tag 701` 层级）+ 混合用途与跨级签发负向校验 |
| **A2** | `att_chain_root` / `att_multikey_matrix` | P2 / 归拢 | Google 2016–2026 官方硬件根（含 2025 EC-P384 / 2026 PQC CA1）锚定、逐级验签、RFC 5280 `AKI↔SKI` 配对、长期 Factory 链 EC 签发 RSA 校验、四维 StrongBox（Feature/XML/VINTF/可达性）与 TEE↔StrongBox 中间证书隔离 |
| **A3** | `att_der_structure` / `att_device_props_gpu` | P2 / 归拢 | 规范 ASN.1 DER Tag 严格升序与最短长度、Tag 709/724 审计、`setDevicePropertiesAttestationIncluded(true)` Tag 710–717 静默丢弃检测、多分区属性与原生无头 Vulkan `vkGetPhysicalDeviceProperties` 物理 GPU `vendorID` 交叉核验 |
| **A4** | `att_binder_aidl` | P3 / `in_proc` | 动态 `dlsym` 调用 `libbinder_ndk.so` 直连 `IKeystoreService/default`，关联 `AIBinder_Class` 后查询 Stable AIDL 元事务 `getInterfaceVersion (0x00ffffff)` / `getInterfaceHash (0x00fffffe)` 与 `getSecurityLevel(TEE)` 句柄单例等价性 |
| **A5** | `att_strongbox_limits` | P4 / 串行清理 | StrongBox 禁区算法负向挑衅（EC P-384 / RSA-4096 / X25519 必拒）与并发 `Signature.initSign()` 硬件槽位 LRU 驱逐观测（`finally` 强制排空回收） |
| **A6** | `att_keymint_bounds` | P4 / 串行清理 | `0B`/`128B`/`129B` Challenge 精确边界、`setMaxUsageCount(1)` 单次防复用与 `Tag 405` 层级、`X25519` `KeyUsage` 校验与 `Ed25519` 活体验签 |
| **A7** | `att_rot_vbmeta` / `att_sentinel_immutability` | P2 / 归拢 | `RootOfTrust` ↔ `ro.boot.vbmeta.*` 与同源分区安全补丁对齐（不跨分区误比）+ 持久化哨兵密钥 `hb_sentinel_v2` 跨会话证书链不可变性监测 |
| **B1** | `zygisk_smaps` | P0 / 归拢 | 仅针对 6 个 Zygote 预加载核心 ELF 校验 `r-xp` `Private_Dirty`/`Shared_Dirty`/`Anonymous == 0`、精确 `PT_GNU_RELRO` 区间 `Private_Dirty == 0`、ARMv9 磁盘 `PT_NOTE(BTI)` vs `smaps VmFlags: bt` 三重基线核验 |
| **B2** | `zygisk_linker_lifo` | P5 / `:probe_b2` | 短命无 UI 进程内先后 `dlopen` 两个纯 C 16KB 对齐零 `atexit` 空库（`libhb_dummy_a/b.so`），审计 `dl_iterate_phdr` 计数器与 `LinkerBlockAllocator` LIFO 槽位分配连续性及纯净无 GPU 匿名页 |
| **B3** | `zygisk_atexit` | P0 / 归拢 | 扫描 `[anon:atexit handlers]` 全部 24B 回调条目（ARM64 TBI/MTE 剥离标签后校验 `fn` 落于已登记 `.so` `r-xp`、`dso` 落于已登记 `PT_LOAD` 含 `[anon:.bss]`），并兼容单体 `_ZL7g_array` 与 Clang LTO 拆分 `_ZL7g_array.0..4` 的 `g_pg/24` 重压实代数不变量 |
| **B4** | `zygisk_anon_elf` | P0 / 归拢 | 内核可执行 VMA ↔ `dl_iterate_phdr` ↔ 后备文件三向闭环 + 反伪装真实 ART JIT 校验（`MAP_SHARED` `r-xs` 成对 `inode`）+ 抹头匿名 ELF 三段拓扑（`r-xp` + 紧邻脏 `r--p` + `rw-p`）+ ARM64 `\x7fELF` 扫描 |
| **B5** | `zygisk_elf_text` / `zygisk_elf_got` / `zygisk_env` | P0 / 归拢 | 全量 `dl_iterate_phdr`（至多 256 库）`R_AARCH64_JUMP_SLOT` 归属核验 + Phase 0b 核心库 `.text` 磁盘-内存逐字节比对 + 去名称化密封 `memfd`（`F_GET_SEALS`）与非 `/dev/socket/` `SO_PEERCRED uid==0` Socket 审计 |
| **B6** | `ksu_priority_inline` / `hma_prio_anchors` | P3 / `in_proc` | 修复为无降权副作用的 `setpriority(PRIO_USER, u, -20)` + Profile 感知窗口 `[userId*100000+10000, +999]` + 零权限动态锚定活跃 `MediaProvider` / 默认桌面 UID 反查内核 `find_user()` 过滤 |
| **B7** | `hma_settings_install_src` | P2 / 归拢 | `Settings.Global.ADB_ENABLED`（`call` vs `query`）与 Bionic `/dev/__properties__` `init.svc.adbd` 及粘性广播 `USB_STATE` 跨层比对 + 未更新只读系统包与自身 `InstallSourceInfo` 签名闭环 |
| **B8** | `hma_multiservice_matrix` / `zygisk_art_*` | P2 / 归拢 | `PackageManager` 内部等价类（`getInstalledPackages == getInstalledApplications`）、`IWebViewUpdateService` 反查、核心 UID 锚点，以及 ART `Modifier.isNative` / 沿父类链查 `ApplicationPackageManager.mPM` / `ClassLoader` 审计 |
| **C1** | `ksu_erofs_statx` | P1 / 归拢 | 严格按 `statfs().f_type == EROFS` 分流（EXT4 不误套）：校验 `(stx_attributes_mask & 0x100874) == 0x14`、`STATX_ATTR_IMMUTABLE`、`!STATX_BTIME` 与不可伪造 `st_ctim` 锚点（免疫 `touch + chcon`） |
| **C2** | `ksu_vfs_mmap_w_ok` | P3 / `fork` | 一次性 `fork()` 子进程内对抽样只读文件执行 `faccessat(W_OK)`（原生 `-EROFS` vs 可写 FS `-EACCES`）、`open(O_RDONLY)` + `mmap(PROT_READ)` → 子进程 `/proc/self/maps` + `mincore` + `fstatfs` + `lgetxattr/fgetxattr` |
| **C3** | `ksu_erofs_dirent` | P1 / 归拢 | 纯 EROFS 目录原始 `getdents64` 物理格式校验（`d_off` 高 32 位与 `0x686D`/`0x6E6D` 游标签名、ASCII 字节字典序、`st_nlink == 2 + subdirs`、`d_ino == stx_ino`）+ `O_PATH` `d_path` 反查 |
| **C4** | `ksu_renameat2_tmpfs` | P3 / `in_proc` | `__NR_renameat2 (276)` 只读父子目录跨 `vfsmount` 预言机（`-EXDEV` vs `-EROFS`）+ `tmpfs` 骨架目录/重建 symlink 特征 + 外部存储 `Android/{data,obb}` `tmpfs` 隔离（豁免 GrapheneOS/CalyxOS） |
| **C5** | `ksu_mount_topo` | P1 / 归拢 | `mountinfo`/`mounts` 一致性、`mountstats` 精确区分 `ENOENT (2)` 与 Release APK 合法 `EACCES (13)`、孤儿 `parent_id`、DLKM `dm-verity`、OEM 只读 `overlay` 四条件结构白名单、Linux 6.12 `STATX_MNT_ID` + `STATX_MNT_ID_UNIQUE` 星爆/幽灵 ID 审计 |
| **C6** | `ksu_global_residue` | P0 / 归拢 | 非 `/sys/kernel/debug` 路径 `debugfs`、`/proc`/`/sys` `tmpfs` 遮蔽（精确豁免 `/sys/fs/cgroup`）、Zygote 继承 `maps` vs `stat()` 设备分裂、带 `_hb_no_loop` SELinux 哨兵的 `/sys/fs/ext4/loop*` 差集、根挂载传播树 |
| **D1 / D2** | `ksu_appzygote_selinux` / `ksu_cross_process_diff` | P5 / `AppZygote` | 合法 `ZygotePreload.doPreload()`（`u:r:app_zygote:s0`）读回 `/sys/fs/selinux/access` 精确权限位掩码（规避原生 `user` 版空 `(type su)` 误报）+ `/sys/fs/selinux/status` `-EIO`/`VmFlags` ABI 校验 + 三进程挂载哈希差分 |
| **D3** | `ksu_prop_integrity` | P0 / 归拢 | `/dev/__properties__/property_info` 二进制 Trie 与只读分区 `*_property_contexts` 零黑名单差集 + Bootloader/cmdline 不可变安全 `ro.*` `prop_info->serial` 计数（剥离 `kLongFlag`）+ `ro.debuggable=0 && service.adb.root=1` 矛盾 |
| **D4** | `ksu_kernel_anchor` | P4 / `fork` | `auxv` `AT_ENTRY` 三源一致 + `[vdso]` `.note.Linux` 二进制 `LINUX_VERSION_CODE` 校验 + 隔离子进程 EL0 `MRS MIDR_EL1` vs `/proc/cpuinfo` |
| **D1A / D2S** | `ksu_abi_oracle` / `ksu_selinux` | P3–4 / `fork` | 动态 `g_pg * 2` 哨兵页 + `SIGSYS` 安全子进程 ABI 预言机（含 `execveat 281`）与主进程 SELinux 强制态 `read()` vs `mmap(g_pg)` |
| **D5** | `ksu_apatch_truncate` | P4 / `fork` | 独立 `fork()` 子进程内执行 `__NR_truncate (45)` 双模预言机（`< 6.7` 未触碰懒分配页 `mincore 0→1`；`>= 6.7` 32MB 已驻留冷页大核 3 轮交错采样） |

---

## 三、跨版本（Android 13–18）与多厂商（OEM）兼容机制

- **页大小与 CPU 硬件特性**：全程使用 `sysconf(_SC_PAGESIZE)` 适配 4KB / 16KB 页（含 `AtexitArray` `g_pg/24` 阈值与 16KB 兼容模式 `.so` 过滤）；统一以 `xpaci`（ARMv8.0 向后兼容 NOP 空间指令 `0xd50320ff`）+ `& 0x00FFFFFFFFFFFFFFULL` 剥离 ARM64 TBI/MTE 高字节标签；BTI 采用「CPU `HWCAP2_BTI` + `libc.so` 基线 + 磁盘 `PT_NOTE`」三重门控。
- **文件系统与 API 分流**：严格以 `statfs().f_type` 区分 EROFS 与 EXT4 只读分区（EXT4 不套 EROFS 规则）；KeyMint 能力按 `SDK_INT` 与 `PackageManager.hasSystemFeature(..., ver)` 双重门控，`ro.vendor.api_level` 自动兼容 `YYYYMM` 格式；未知未来 Android 18 Tag/结构体/Seccomp 变更均按自检优雅降级为 `UNAVAILABLE`。
- **结构语义 OEM 过滤**：通过 `ro` + 无 `upperdir/workdir` + 全部 `lowerdir` 锚定只读系统/OEM 分区四条件结构白名单，自动兼容 OPLUS（`overlay-overlay`/`oplus_overlay`/`/my_*`/`/mnt/opex`）、小米（`/mnt/vendor/mi_ext`/`-74`）、三星（`/prism`/`/optics`/`FIVE`/`PROCA`/Knox）、vivo（`/vgc`）、华为（无 GMS CBG Root）与多开分身 / Private Space（`myUserId != 0`）。

---

## 四、数据借鉴与资料来源

本项目所有协议规范、硬件根摘要、系统结构体布局与误报排除思路均源自公开权威文档与开源社区研究，完整清单与链接请参阅：[docs/REFERENCES_AND_SOURCES.md](docs/REFERENCES_AND_SOURCES.md)。

---

## 五、目录结构与构建指南（Windows PowerShell）

```text
SideChannelDetector/
├── native-core/
│   ├── include/hb_probe.h           # 原生引擎公共接口、探针掩码与 raw_arena 定义
│   ├── src/
│   │   ├── hb_syscall_arm64.h       # ARM64 raw svc #0、cntvct/midr 与 TBI/XPACI 工具
│   │   ├── hb_internal.h            # 内部快照、VFS 与 statx 结构定义
│   │   ├── hb_snapshot.c            # Phase 0a 进程快照、Phase 1 VFS 遍历与 OEM 白名单
│   │   ├── hb_engine.c              # Phase 0->5 拓扑调度器与单探针 CSV 解析
│   │   ├── hb_ksu.c                 # C1-C6 / B6 / D1A / D2S / D3 / D4 / D5 实现
│   │   ├── hb_zygisk.c              # B1 / B3 / B4 / B5 实现
│   │   ├── hb_b2_appzygote.c        # B2 (:probe_b2) & D1/D2 (AppZygote/Isolated)
│   │   ├── hb_keystore_binder.c     # A4 Native libbinder_ndk & 无头 Vulkan GPU 探测
│   │   └── hb_json.c                # 动态扩容 JSON 序列化器
│   └── cli/main.c                   # 独立 ARM64 CLI (支持 --probe / --phase / --raw)
├── app/
│   └── src/main/
│       ├── cpp/                     # CMakeLists.txt、jni_bridge.c、hb_dummy_a/b.c
│       └── java/com/scdetector/app/ # KeyAttestation / HmaRemote / Batch2Isolated / ZygiskArt / MD3E UI
├── docs/
│   ├── ARCHITECTURE_AND_PROBES.md   # 26 组探针深度原理、兼容矩阵与 OEM 过滤细则
│   └── REFERENCES_AND_SOURCES.md    # 全部参考项目、规范来源与致谢说明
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
- Debug 构建无需签名文件；Release 构建请先复制 `keystore.properties.example` 为 `keystore.properties` 并填写本地密钥信息：
```powershell
.\gradlew.bat :app:assembleDebug
# 或配置 keystore.properties 后构建 16KB 对齐、R8 优化发布版：
.\gradlew.bat :app:assembleRelease
```

### 3. 单探针独立研究采样示例（PowerShell）
```powershell
# CLI 单探针与分阶段原始数据采集
adb push .\build-cli\hb_cli /data/local/tmp/hb_cli
adb shell "chmod +x /data/local/tmp/hb_cli"
adb shell "/data/local/tmp/hb_cli --list-probes"
adb shell "/data/local/tmp/hb_cli --probe C1,C3,C5 --raw"
adb shell "/data/local/tmp/hb_cli --phase 0 --raw --json"

# App 无 Root untrusted_app 沙盒单探针与全量采集
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe A1,A4 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe B2 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe D1,D2 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true"
```
