<div align="center">

<img src="docs/assets/logo.svg" width="96" height="96" alt="Honeypot Detector Logo" />

# Honeypot Detector

**面向 Android 9–18（重点覆盖 13–18）无特权应用沙盒的确定性系统完整性研究框架**

**简体中文** · [English](README.en.md) · [繁體中文](README.zh-TW.md) · [日本語](README.ja.md)

[![Release](https://img.shields.io/github/v/release/mingzun09/Honeypot-Detector?style=flat-square&color=F59E0B&label=Release)](https://github.com/mingzun09/Honeypot-Detector/releases/latest)
[![Android](https://img.shields.io/badge/Android-9%E2%80%9318%20(API%2028%2B%20%C2%B7%20Focus%2013%E2%80%9318)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://source.android.com/)
[![Native](https://img.shields.io/badge/Core-Zero--STL%20C%2B%2B20%20%C2%B7%20Kotlin-00599C?style=flat-square)](#一多语言核心架构与零污染流水线)
[![ABI](https://img.shields.io/badge/ABI-arm64--v8a%20%C2%B7%20armeabi--v7a%20%C2%B7%20x86__64-0091BD?style=flat-square)](https://developer.android.com/ndk/guides/abis)
[![Page Size](https://img.shields.io/badge/Page%20Size-4KB%20%2F%2016KB%20Aligned-6750A4?style=flat-square)](https://developer.android.com/guide/practices/page-sizes)
[![Probes](https://img.shields.io/badge/Probes-55%20Deterministic%20Checks-126B56?style=flat-square)](#二4-大技术域与-55-项探针全景矩阵)
[![License](https://img.shields.io/badge/License-MIT-3B82F6?style=flat-square)](LICENSE)

[下载最新版 APK](https://github.com/mingzun09/Honeypot-Detector/releases/latest) · [架构与流水线](#一多语言核心架构与零污染流水线) · [55 项探针矩阵](#二4-大技术域与-55-项探针全景矩阵) · [客户端与报告](#三客户端体验与结构化分析报告) · [多厂商校准](#四跨版本与多厂商oem实机校准摘要) · [源码构建与测试](#五目录结构构建与测试指南windows-powershell) · [架构详解](docs/ARCHITECTURE_AND_PROBES.md)

</div>

---

> [!IMPORTANT]
> **研究用途与来源声明**：本项目代码、架构设计与技术文档均由 **Gemini Neon** 生成，仅供 Android 系统安全机制、底层完整性校验原理与跨厂商兼容性工程研究学习参考，不代表任何正式、商业或生产级别的检测能力，亦不构成对任何设备、系统或应用运行环境的安全背书。请勿直接用于生产风控、合规认证或违反法律法规与平台协议的场景。

---

## 核心特性一览

| 维度 | `v2.6.8` 设计指标 |
| :--- | :--- |
| **运行边界** | 普通无特权应用沙盒（无特殊权限、`Seccomp=2`），55 项检测 100% 离线执行；网络权限仅用于设置页手动检查更新（强制 HTTPS、限定 GitHub 域名、64KB 响应上限）。 |
| **原生底座** | 零 STL C++20（`-DANDROID_STL=none -fno-exceptions -fno-rtti -fno-use-cxa-atexit`）+ RAII 原语 + ARM64 / ARM32 / x86_64 最小系统调用抽象层，64 位支持 16KB 页对齐，零 `libc++` / `__cxa_atexit` 自污染。 |
| **确定性不变量** | 全部 55 项检测基于 AOSP 与 Linux 内核源码级行为不变量及自校准通道，标题均采用中性异常表述，每项输出完整结论摘要、核心证据串与全量 `rawEvidence` 原始字段。 |
| **密钥与生物认证** | 内置 Google 官方硬件证明根证书（2016–2026，含后量子根）与 **1,828** 条官方离线吊销快照；集成官方 SOTER SDK（BSD-3-Clause）；支持 6 态启动状态判别与离线纯 RKP 安全降级。 |
| **客户端与验证** | Material 3 Expressive（紧凑分组圆角列表、渐进折叠遥测与取证、随滚收拢 FAB、三档宽屏响应式 / NavigationRail 双栏仪表盘、实时阶段与波浪进度、中英双语、动态取色与 `.md` / JSON 导出）；通过 44 项 JVM 单测、95 项原生双架构（`x86_64` / `arm64-v8a`）单测与 Release Lint 0 错误校验。 |

---

## 一、多语言核心架构与零污染流水线

### 1.1 多语言职责边界

| 层级 | 技术栈 | 职责范围与内存安全策略 |
| :--- | :--- | :--- |
| **底层系统调用层** | ARM64 / ARM32 / x86_64 最小汇编（`hb_arch_syscall.hpp`、`hb_syscall_arm32.S`） | 提供直接系统调用封装、`fork` 后异步信号安全调用与受控架构指令访问，非目标架构自动提供安全退化路径。 |
| **原生探针核心** | 零 STL C++20（`native-core/src/*.cpp`、`hb_raii.hpp`） | 使用 `ScopedFd`、`ScopedMmap`、`OwnedBuf`、`SafeJsonWriter`、`ScopedAIBinder`、`ScopedAParcel`、`CheckedSpan` 消除空指针与资源泄漏，不链接 `libc++` 避免污染链接器与退出回调表。 |
| **Android 编排与 UI** | Kotlin + Jetpack Compose MD3E（`app/src/main/java/...`） | 通过 `NativeProbeGateway` 与 `ProbePipelinePlanner` 解耦原生桥接与调度编排，支持跨子域定向探测、硬件密钥证明解析、SOTER 协议校验与结构化 `.md` 报告生成。 |

### 1.2 6 阶段零自污染流水线

多项检测若无序混跑会互相干扰（例如提前 `fork()` 会改变内存页写时复制状态、提前加载库会改变链接器空闲槽位、并发占用硬件密钥槽位会互相驱逐）。因此 `v2.6.8` 按副作用大小将全部检测排成 6 个阶段：前两阶段先只读冻结现场，后续阶段再逐步执行有副作用的检测，并将改变进程状态的操作放入一次性子进程或独立进程中完成（配备全链路引擎看门狗、Native `fork()` 超时回收与 RKP 网络超时自适应硬件加速）。

```mermaid
flowchart TD
    P0["Phase 0 · 只读快照（归拢式）<br/>最先冻结内存映射、挂载表、文件句柄、已加载库与系统属性<br/>供内存完整性、退出回调、信号处理器、属性与策略时间戳类检测复用"]
    P1["Phase 1 · 只读分区遍历（归拢式）<br/>一次有界遍历系统只读分区与热点文件/目录<br/>供元数据、目录布局、挂载拓扑、句柄一致性与目录游标类检测复用"]
    P2["Phase 2 · 证书链与系统服务审计（归拢式）<br/>一次生成标准密钥矩阵，完成证书链、信任根、吊销与启动态判别<br/>并只读审计调试设置、多服务可见性与运行时代理"]
    P3["Phase 3 · 低副作用单点检测（分段式）<br/>原生密钥库接口、编译守护套接字、只读映射写权限、跨挂载重命名<br/>文件事件监控、优先级双向一致性、安全强制模式"]
    P4["Phase 4 · 高副作用强隔离检测（分段式）<br/>密钥协议边界、强安全芯片约束、操作句柄生命周期、密钥特征差分串行执行<br/>内核入口、系统调用 ABI、截断边界与阈值阶跃各自在一次性子进程中执行"]
    P5["Phase 5 · 跨进程对照（分段式，后台并行）<br/>生物认证硬件密钥协议、无界面进程链接器分配、早期读写记账<br/>隔离孵化器策略审计、配置镜像一致性与三进程视野差分"]

    P0 --> P1 --> P2 --> P3 --> P4 --> P5
```

---

## 二、4 大技术域与 55 项探针全景矩阵

> [!TIP]
> 每项检测的完整原理、AOSP / Linux 内核源码依据与降级边界见 [docs/ARCHITECTURE_AND_PROBES.md](docs/ARCHITECTURE_AND_PROBES.md)。下表按技术域折叠，点击即可展开查看与 App 卡片完全一致的 55 项检测清单。

| 技术域 | 数量 | 核心覆盖范围 | 执行阶段 |
| :--- | :---: | :--- | :---: |
| **域 A · 硬件证明与密钥链** | **14** | 证书链与官方硬件根、DER / CBOR 解析、RKP 与 1,828 条离线 CRL、KeyMint / StrongBox 协议边界、原生 Keystore2 Binder、SOTER 生物认证硬件密钥 | P2 · P3 · P4 · P5 |
| **域 B · 运行时、进程空间与系统服务** | **24** | 核心 ELF 脏页 / RELRO / BTI / 代码段与 2,048 库 GOT 审计、Bionic `atexit`、CFI 影子页、双层 `rt_sigaction`、SELinux 策略审计、跨服务可见性、安装会话、可见性时序/存储与跨服务配置账本审计 | P0 · P2 · P3 · P4 · P5 |
| **域 C · 挂载拓扑与文件系统** | **9** | 只读分区元数据与目录物理布局、8 KiB 流式只读映射校验、跨挂载重命名边界、挂载拓扑与传播组过滤、句柄与 `inotify` 底层一致性 | P0 · P1 · P3 |
| **域 D · 内核底座与安全策略** | **8** | 隔离孵化器安全状态页、三进程挂载与目录视野差分、属性共享内存域、进程入口与 vDSO / CPU 标识、系统调用 ABI 哨兵页与策略时间戳断层 | P0 · P3 · P4 · P5 |

<details>
<summary><strong>域 A：硬件证明与密钥链（14 项）</strong></summary>

| 编号 | 检测项（展示标识） | 阶段 | 检测原理 |
| :--- | :--- | :---: | :--- |
| **A1** | 证明密钥双引擎一致性与跨级隔离（`att_attest_key_split`） | P2 | 用同一 TEE 分别签发普通密钥与「证明密钥」派生密钥，比对两者的信任根、版本与安全级别是否一致，并确认混合用途、跨安全级签发会被硬件拒绝。 |
| **A2** | 硬件证书链签名与信任根校验（`att_chain_root`） | P2 | 逐级验签证书链与密钥标识符衔接，确认最终锚定在 Google 官方硬件根证书。 |
| **A2** | 多密钥矩阵与安全芯片声明一致性（`att_multikey_matrix`） | P2 | 交叉比对 EC、RSA 与强安全芯片在系统特性、厂商配置和证书中的声明是否自洽；对未预置远程配置的设备做活体确认，避免误报。 |
| **A3** | 硬件证明 DER 结构与扩展字段校验（`att_der_structure`） | P2 | 按规范校验证明扩展的编码顺序与关键字段，识别被软件重新拼装的证明结构。 |
| **A3** | 设备属性证明与物理 GPU 一致性（`att_device_props_gpu`） | P2 | 比对证书中的品牌/型号与系统属性、真实 GPU 厂商信息，识别被静默剥离或篡改的设备属性。 |
| **A4** | 原生密钥库 AIDL 元数据与句柄单例（`att_binder_aidl`） | P3 | 直接与系统密钥库服务通信，校验接口版本、接口哈希与安全级别句柄是否同源且唯一。 |
| **A5** | 强安全芯片算法禁区与硬件约束（`att_strongbox_limits`） | P4 | 请求强安全芯片不支持的算法，确认被硬件拒绝；软件模拟实现往往会错误放行。 |
| **A6** | 密钥证明协议边界与单次使用约束（`att_keymint_bounds`） | P4 | 测试挑战值长度边界、单次使用次数、密钥协商用途与导入来源等协议约束是否被严格执行。 |
| **A7** | 信任根摘要与同源安全补丁一致性（`att_rot_vbmeta`） | P2 | 比对证书信任根中的启动密钥/摘要与系统属性、同分区补丁级别、ROM 编译时间的因果关系，并识别属性被改写后留下的残痕。 |
| **A7** | 持久化哨兵密钥链不可变性监测（`att_sentinel_immutability`） | P2 | 首次运行时保存一把哨兵密钥，之后每次比对其证书链是否被静默替换，并实时验签。 |
| **A8** | 远程配置、证书吊销与启动态判别（`att_rkp_crl_egreen`） | P2 | 解析远程密钥配置中服务端签名的启动状态，比对离线官方吊销列表与模块哈希，将启动态细分为 6 种（原生绿、伪装绿、强制橙等）。 |
| **A9** | 密钥库操作句柄生命周期与异常链一致性（`att_binder_lifecycle`） | P4 | 观察密钥操作的中止/完成流程、异常信息格式、「仅限早期启动」密钥的拒绝行为与加密耗时下限，识别合成的代理密钥库。 |
| **A10** | 密钥特征闭环与包装导入差分（`att_char_wrap_diff`） | P4 | 比对证书声明与密钥库底层记录的硬件特征是否一致，并通过包装密钥导入、单次使用的差分行为识别证明链篡改。 |
| **A11** | 生物认证硬件密钥协议与边界校验（`biometric_key_protocol`） | P5 | 集成官方 SOTER SDK，校验生物认证硬件密钥的签名根、未认证签名的拒绝行为、参数边界、设备标识一致性与安全环境（TA）存活状态；兼容各厂商合法差异，并联合 C3 / C5 / D2 / B16 识别「服务被隐藏后伪装为不支持」。 |

</details>

<details>
<summary><strong>域 B：运行时、进程空间与系统服务（24 项）</strong></summary>

| 编号 | 检测项（展示标识） | 阶段 | 检测原理 |
| :--- | :--- | :---: | :--- |
| **B1** | 核心共享库脏页、RELRO 与 BTI 完整性（`elf_smaps_relro_bti`） | P0 | 预加载的 6 个核心库代码段应保持零脏页、只读重定位区不应被私有改写；同时核对 ARMv9 BTI 标记与异常的影子备份映射。 |
| **B2** | 隔离进程链接器槽位分配与匿名页校验（`isolated_linker_alloc`） | P5 | 在无界面短命进程中先后加载两个空库，观察链接器分配器的槽位回收规律与匿名可执行页。 |
| **B3** | 进程退出回调表指针合法性与重压实代数（`bionic_atexit_audit`） | P0 | 遍历进程退出回调表，确认每个回调都指向已登记的系统库代码，并校验回调表重压实的数学规律。 |
| **B4** | 内存映射与链接器闭环及隐身镜像审计（`vma_linker_closure`） | P0 | 将内存映射与链接器已加载列表对账，找出未登记的可执行页、抹去头部的 ELF 镜像、伪装的 JIT 缓存与锁定跳板页。 |
| **B5** | 核心共享库代码段磁盘与内存一致性（`core_elf_text_audit`） | P0 | 将核心库的内存代码段（最高 32MB）与磁盘文件逐字节比对。 |
| **B5** | 全量符号跳转表与全局偏移表归属审计（`full_elf_got_audit`） | P0 | 审计至多 2,048 个已加载库的 `DT_REL` / `DT_RELA` 函数跳转表项（分块安全拷贝），确认全部指向合法的函数入口。 |
| **B5** | 进程句柄、匿名内存文件与套接字环境（`proc_fd_memfd_env`） | P0 | 检查异常密封的匿名内存文件、伪装真实路径的匿名包装句柄（`ANON_INODE_FS_MAGIC` / 字符设备零设备号）、连向特权对端的套接字与线程状态。 |
| **B6** | 用户进程优先级系统调用双向一致性（`user_prio_consistency`） | P3 | 对比按用户查询与设置优先级的双向结果，并以「主动上下文切换计数 1:1 锁步」识别被用户态通知机制拦截的系统调用。 |
| **B6** | 核心存活系统锚点 UID 优先级查询（`live_anchor_prio`） | P3 | 对必然在运行的系统组件 UID 查询优先级，确认它们没有被选择性隐藏。 |
| **B7** | 系统调试设置一致性与安装来源签名闭环（`debug_settings_install_src`） | P2 | 交叉比对设置项、底层属性与 USB 状态中的调试开关，并校验系统包的安装来源签名闭环（兼容 Android 17 原生脱敏）。 |
| **B8** | 多系统服务包可见性与列表单调性（`multiservice_pkg_matrix`） | P2 | 从包管理、WebView、桌面、媒体等多个系统服务交叉查询同一批应用，识别只在部分通道被隐藏的情况。 |
| **B8A** | 运行时核心方法标记与构造器完整性（`runtime_method_ctor`） | P2 | 检查框架纯 Java 方法是否被改成本地方法、核心构造器的访问级别是否被篡改。 |
| **B8A** | 系统服务 Binder 与管理器代理完整性（`service_binder_proxy`） | P2 | 确认包管理器等系统服务的代理对象仍是系统原生类。 |
| **B8A** | 类加载器链与反射调用栈完整性（`classloader_stack_audit`） | P2 | 检查类加载器层级与调用栈中是否混入外来模块。 |
| **B9** | 全局 SELinux 策略类型与越权规则审计（`sepolicy_neverallow_audit`） | P5 | 在隔离孵化器中查询内核策略，识别非原厂注入的策略类型与违反 Android 兼容性规范（CTS neverallow）的越权规则。 |
| **B10** | 控制流完整性影子页零残影校验（`cfi_shadow_integrity`） | P0 | 扫描已驻留的控制流完整性影子页，找出与所有已加载库都对不上的永久残影——即使注入代码自行卸载也会留下。 |
| **B11** | 编译守护抽象套接字与编译参数异常（`dex2oat_socket_audit`） | P3 | 探测由编译器文件元数据推导出的异常抽象套接字与编译参数降级；系统禁止读取元数据时自动降级为「不可用」。 |
| **B12** | 信号处理器归属与备用信号栈闭环（`sigaction_ownership`） | P0 | 对致命信号执行用户态与内核原始 `rt_sigaction` 双层只读审计，确认处理器与备用栈均落在已登记的系统库代码段内。 |
| **B13** | 隔离视角配置镜像与活体进程一致性（`isolated_profile_cgroup`） | P5 | 在隔离进程中比对应用配置目录与数据目录、活体进程组与优先级查询结果，识别按应用的选择性隐藏（应用卸载残留不会误报）。 |
| **B14** | 用户优先级查询跨阈值响应阶跃异常（`prio_threshold_step`） | P4 | 对不存在的 UID 在 10000 边界两侧做对称计时采样，识别选择性规则带来的响应阶跃（启发式，含 1.5 秒超时保护）。 |
| **B15** | 进程早期读写记账与通道自检（`early_io_accounting`） | P5 | 对比名称等长的普通进程与隔离进程在启动最早时刻的内核读写计数，识别额外的二进制短写通信握手（启发式，已过滤厂商日志干扰）。 |
| **B16** | 安装会话包存在性与侧载记录闭环审计（`pkg_installer_oracle`） | P5 | 零权限结合增量安装会话校验短路差异（三点正负自校准 + 命中近邻复核，零弹窗）、合规深链与打包结构多信号审计（穿透改包名/重打包）及厂商只读侧载记录，核验高风险特权/注入管理包并联动 A11 反隐藏。 |
| **B17** | 应用可见性时序与存储元数据联合审计（`pkg_visibility_correlator`） | P5 | 绕过客户端缓存直调无缓存包查询 Binder（定向高危包交错 ABBA 漏斗 + 活体第三方 UID 单峰右尾离群检验），并联合 `/data/app` 文件系统元数据物理下界与自校准外部存储目录残留交叉核验（同包双通道命中升级 Tier 1）。 |
| **B18** | 跨服务包可见性与系统配置账本审计（`cross_service_pkg_oracle`） | P5 | 零权限、零 Hidden API 绕过联合 5 条自校准跨服务通道：Android 15+ 公开 `LauncherApps#getAppMarketActivityIntent` 三点单例比对（含粗暴返 `null` 篡改识别）、AOSP 跨服务与 `DeviceIdle` 门控核验、品牌门控 OEM 只读服务（ColorOS 进程/权限库、小米/三星/vivo 公开权限库/荣耀）及 41 项多品牌系统配置与原生属性账本（并与 B17 时序联合提权、协同 A11）。 |

</details>

<details>
<summary><strong>域 C：挂载拓扑与文件系统（9 项）</strong></summary>

| 编号 | 检测项（展示标识） | 阶段 | 检测原理 |
| :--- | :--- | :---: | :--- |
| **C1** | 只读分区元数据属性与合成节点异常（`vfs_ro_metadata`） | P1 | 只读分区文件应保留文件系统原生的属性标记、不可变位与合法节点号范围；同时识别属性自相矛盾的虚拟目录。 |
| **C2** | 隔离子进程只读映射与写权限异常（`vfs_ro_mmap_w_ok`） | P3 | 在一次性子进程中通过 8 KiB 流式解析 `/proc/self/maps`，检查只读文件的写权限返回值与映射后的设备/节点信息是否一致，识别被重定向到可写分区的文件。 |
| **C3** | 只读目录物理布局与真实路径异常（`vfs_ro_dirent`） | P1 | 校验只读目录的偏移、字典序、链接数与「目录字节账本」，识别被过滤隐藏的目录项；即使目录大小和链接数被伪造也能发现。 |
| **C4** | 跨挂载点重命名边界与临时骨架目录异常（`vfs_rename_boundary`） | P3 | 利用跨挂载点重命名返回的错误码差异，识别隐藏的子挂载与临时骨架目录。 |
| **C5** | 挂载拓扑、挂载间隙与叠加挂载异常（`vfs_mount_topology`） | P1 | 审计挂载表视图一致性、孤立的父挂载、后置挂载与非厂商叠加挂载（内置厂商合法只读叠加白名单），同时记录经传播组连续性过滤后的挂载标识间隙遥测（免疫强停冷启时的内核号池碎片）。 |
| **C6** | 全局异常挂载残留与预加载页内容异常（`vfs_global_residue`） | P0 | 检查非标准调试文件系统、系统目录遮蔽、只读映射孤立设备号（懒卸载后脱离挂载表），以及孵化器预加载内存页与磁盘内容是否一致。 |
| **C7** | 句柄挂载标识与文件系统元数据一致性（`vfs_fdinfo_consistency`） | P1 | 将文件句柄信息、文件元数据与文件系统标识三方比对，识别路径级拦截。 |
| **C8** | 只读目录定位幂等性与游标序列异常（`vfs_dir_lseek`） | P1 | 原生只读目录的末尾定位应可重复、目录游标应为物理偏移；虚拟目录视图会暴露出递增的游标序列。 |
| **C9** | 文件事件监控底层设备号与句柄异常（`vfs_inotify_fdinfo`） | P3 | 文件监控句柄会暴露真实的底层设备号与节点号，与常规查询结果不一致即说明存在重定向。 |

</details>

<details>
<summary><strong>域 D：内核底座与安全策略（8 项）</strong></summary>

| 编号 | 检测项（展示标识） | 阶段 | 检测原理 |
| :--- | :--- | :---: | :--- |
| **D1** | 隔离孵化器安全策略与状态页一致性（`appzygote_selinux_status`） | P5 | 在隔离孵化器中交叉核对 SELinux 访问决策序号、强制状态与状态页的多维接口行为，识别伪造的状态页与策略热重载。 |
| **D2** | 多进程只读挂载与目录视野差分异常（`tri_process_view_diff`） | P5 | 主进程、隔离孵化器与隔离进程三方比对只读挂载与关键目录/文件指纹，识别按进程分配的不同视野。 |
| **D2S** | 安全强制模式与策略接口访问异常（`selinux_enforcing_audit`） | P3 | 普通应用本应无权读取策略接口；一旦能读取，即说明系统处于宽容模式。 |
| **D3** | 系统属性共享内存域与只读属性篡改（`prop_area_integrity`） | P0 | 审计属性共享内存的域划分、只读属性写入计数、映射节点替换与序列文件相对 `ctime` 滞后、用户构建异常调试属性、删除墓碑与物理分配顺序。 |
| **D4** | 进程入口锚点、内核版本与芯片标识一致（`kernel_entry_anchor`） | P4 | 比对进程入口地址的三个来源、vDSO 中的内核版本与处理器硬件标识。 |
| **D1A** | 内核系统调用 ABI 优先级与哨兵页校验（`kernel_abi_guard`） | P4 | 在一次性子进程中用哨兵页验证系统调用的参数校验顺序是否符合原生内核，并在允许重启系统调用时复核是否存在异常句柄注入。 |
| **D5** | 负长度截断系统调用边界行为异常（`abi_truncate_boundary`） | P4 | 在 ARM64 上测试原生内核对负长度截断请求的快速失败与访存边界特征；非 ARM64 架构自动安全降级为「不可用」。 |
| **D6** | 策略节点时间戳断层与服务软重启代际（`policy_timestamp_chronometer`） | P0 | 检测策略节点修改时间与开机时间之间的断层，以及核心服务软重启代际计数与崩溃恢复计数属性一致性。 |

</details>

---

## 三、客户端体验与结构化分析报告

- **紧凑卡片，完整取证**：主页卡片默认折叠，保持一屏清爽；点开任意检测项即可看到完整的结论摘要、核心证据串与全部原始字段，无任何截断。异常卡片同样默认折叠，避免刷屏。
- **双语与深浅色**：界面与 55 项检测标题/摘要自动跟随系统中英文（Android 13+ 支持单应用语言设置）；支持「跟随系统 / 浅色 / 深色」三档切换与 Material You 动态取色。
- **结构化 `.md` 报告**：一键导出 Markdown 分析文件，包含运行环境总览、分域汇总、硬件密钥认证遥测、生物认证硬件密钥健康遥测、置顶的异常详情、55 项总览矩阵与按技术域折叠的原始取证附录；也可一键复制原始 JSON。
- **手动检查更新**：设置页可手动读取仓库 [update.json](update.json) 检查新版本，并一键复制完整 SHA-256 校验值。

---

## 四、跨版本与多厂商（OEM）实机校准摘要

| 厂商 / 平台 | 已适配的量产机合法差异 | 零误报处理策略 |
| :--- | :--- | :--- |
| **OnePlus / OPPO / Realme（一加 15 · OPD2404 · RMX5060 等）** | 厂商专属只读叠加挂载（`/my_*`、`/mnt/opex`）；TEE 与强安全芯片跨代版本共存；联发科 Trustonic 安全环境对未认证签名返回零指纹标识，且设备标识以文本形式返回 | 结构化只读叠加挂载白名单；允许跨代版本；Android 16+ 自动切换系统模块哈希接口；生物认证协议按签名与硬件声明判定，并自动归一化设备标识编码 |
| **Xiaomi / Redmi（小米 17 Pro Max · K80 至尊版 · 2604FRK1EC · K60 · HyperOS 3/4）** | HyperOS 专属只读叠加挂载（`/mnt/vendor/mi_product/`）；国行设备强安全芯片未预置远程配置；联发科证明密钥证书模板差异；SOTER 服务位于 `/product/app`、旧接口返回空值，且联发科 `ut_TEE` 安全环境未认证签名会返回缓存的非零硬件指纹标识 | 扩充厂商只读叠加白名单；以无证明活体探测识别「未预置」；豁免合法证书模板差异；生物认证按 VINTF HAL 家族双向校对安全环境标识，放行非高通原厂已验签的缓存指纹回执并忽略旧接口空值，同时将 `/product/app` 纳入三进程视野差分 |
| **Samsung / vivo / Huawei / Pixel** | 三星扩展安全属性；跨分区厂商补丁级别合法滞后；华为无 GMS 设备使用自有根证书；Google 旧根证书过期 | 放行三星扩展属性；只做同分区补丁比对；识别华为根证书；遵循 Google 旧根证书过期豁免规则 |
| **LineageOS / 原生无 SOTER 的 ROM** | 不集成生物认证硬件密钥服务；部分 ROM 的密钥库会返回空异常信息 | 生物认证检测安全降级为「不可用」；原生层对空字符串做防护，避免闪退 |

---

## 五、目录结构、构建与测试指南（Windows PowerShell）

```text
SideChannelDetector/
├── native-core/
│   ├── include/hb_probe.h           # 公共 C ABI 接口与探针位掩码定义
│   ├── src/
│   │   ├── hb_arch_syscall.hpp      # ARM64 / ARM32 / x86_64 直接系统调用与跨架构退化抽象
│   │   ├── hb_syscall_arm64.h       # ARM64 兼容别名头
│   │   ├── hb_syscall_arm32.S       # ARM32 EABI 最小汇编系统调用桥（保护 r7）
│   │   ├── hb_raii.hpp              # 零 STL RAII 原语（ScopedFd / ScopedMmap / OwnedBuf / SafeJsonWriter / CheckedSpan）
│   │   ├── hb_internal.h            # 内部快照与文件系统遍历结构
│   │   ├── hb_snapshot.cpp          # Phase 0 只读快照、Phase 1 只读分区遍历与厂商白名单
│   │   ├── hb_engine.cpp            # Phase 0→5 调度与单探针参数解析
│   │   ├── hb_ksu.cpp               # 挂载拓扑、文件系统、优先级与内核底座类检测
│   │   ├── hb_zygisk.cpp            # 进程内存、链接器、代码段与双层信号处理器检测
│   │   ├── hb_b2_appzygote.cpp      # 无界面进程、隔离孵化器与三进程视野类检测
│   │   ├── hb_keystore_binder.cpp   # 原生密钥库接口、操作句柄与密钥特征提取（ScopedAIBinder / ScopedAParcel）
│   │   └── hb_json.cpp              # 安全 JSON 序列化
│   ├── cli/main.cpp                 # 独立多架构命令行工具（支持 --probe / --phase / --raw）
│   └── tests/hb_unit_tests.cpp      # 原生 C++20 单元测试套件（95 项断言）
├── app/
│   ├── build.gradle.kts             # 三架构（arm64-v8a / armeabi-v7a / x86_64）+ -DANDROID_STL=none + Release Lint
│   ├── lint.xml                     # 最小化 Lint 配置（保留完整 NewApi / MissingPermission 校验）
│   ├── src/main/
│   │   ├── assets/attestation_status_snapshot.json  # Google 官方吊销列表离线快照（1,828 条）
│   │   ├── cpp/                     # CMakeLists.txt、JNI 桥接、早期读写记账（hb_io_early.cpp）与 16KB 纯 C 空库
│   │   ├── res/                     # 矢量蜜罐图标、中英双语资源、深浅色主题与 FileProvider
│   │   └── java/com/scdetector/app/ # NativeProbeGateway、ProbePipelinePlanner、证明/SOTER 引擎、报告与 MD3E UI
│   └── src/test/java/com/scdetector/app/  # 6 组 Kotlin JVM 单元测试（44 项测试）
├── soter-core/                      # 离线集成的官方 Tencent/soter SDK（BSD-3-Clause，见 soter-core/LICENSE）
├── soter-stubs/                     # 仅编译期使用的兼容存根（不打入 APK）
├── docs/
│   ├── assets/logo.svg              # 仓库矢量图标
│   ├── ARCHITECTURE_AND_PROBES*.md  # 多语言架构、检测原理与兼容性详解
│   └── REFERENCES_AND_SOURCES*.md   # 多语言参考规范、开源项目与致谢
├── update.json                      # 版本清单（供设置页手动检查更新）
├── README*.md                       # 多语言自述文档（简中 / EN / 繁中 / 日本語）
├── keystore.properties.example      # Release 签名配置模板（请勿提交真实密钥）
└── LICENSE                          # MIT License
```

### 1. 构建 Android APK 与质量校验

```powershell
# 运行全部 JVM 单元测试（44 项）
.\gradlew.bat :app:testDebugUnitTest

# 运行完整 Release Lint 静态检查（0 错误门禁）
.\gradlew.bat :app:lintRelease

# Debug 构建（无需本地签名文件）
.\gradlew.bat :app:assembleDebug

# Release 构建（先复制 keystore.properties.example 为 keystore.properties 并填入本地密钥）
.\gradlew.bat :app:assembleRelease
```

### 2. 编译独立原生命令行工具与原生单元测试（`hb_cli` / `hb_unit_tests`）

通过 CMake 开启 `-DHB_BUILD_NATIVE_TOOLS=ON`（强制 `-DANDROID_STL=none`，可按需切换 `arm64-v8a` / `armeabi-v7a` / `x86_64`）：

```powershell
$sdk   = "$env:LOCALAPPDATA\Android\Sdk"
$cmake = "$sdk\cmake\3.31.6\bin\cmake.exe"
$ninja = "$sdk\cmake\3.31.6\bin\ninja.exe"
$ndk   = "$sdk\ndk\27.3.13750724"

& $cmake -S ".\app\src\main\cpp" -B ".\build-cli\arm64-v8a" -G Ninja `
  -DCMAKE_MAKE_PROGRAM="$ninja" `
  -DCMAKE_TOOLCHAIN_FILE="$ndk\build\cmake\android.toolchain.cmake" `
  -DANDROID_ABI=arm64-v8a -DANDROID_PLATFORM=android-28 `
  -DANDROID_STL=none -DHB_BUILD_NATIVE_TOOLS=ON

& $cmake --build ".\build-cli\arm64-v8a" --target hb_cli hb_unit_tests
```

### 3. Debug 构建单探针 / 全量调试命令（PowerShell）

> [!NOTE]
> 自 `v2.6.0` 起，通过外部 Intent 自动触发扫描并落盘（`auto_run`）仅在 **Debug 构建**（`BuildConfig.DEBUG`）生效，Release 构建已默认关闭该通道以保护运行隐私。

```powershell
# 单项或全量自动扫描（仅 Debug 构建，结果导出到应用私有目录 latest_report.json 与 latest_report.md）
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe A8 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true --es probe B9,B10,B11 --ez raw true"
adb shell "am start -n com.scdetector.app/.MainActivity --ez auto_run true"

# 切换会话深浅色或直达设置页
adb shell "am start -n com.scdetector.app/.MainActivity --es theme dark --es tab settings"
```

---

## 六、参考规范与数据来源

完整的规范引用、内核源码依据与开源社区致谢请参阅：[docs/REFERENCES_AND_SOURCES.md](docs/REFERENCES_AND_SOURCES.md)。
