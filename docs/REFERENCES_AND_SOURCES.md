# 数据借鉴、规范依据与参考来源说明

**简体中文** · [English](REFERENCES_AND_SOURCES.en.md) · [繁體中文](REFERENCES_AND_SOURCES.zh-TW.md) · [日本語](REFERENCES_AND_SOURCES.ja.md)

> **声明**：本项目由 **Gemini Neon** 生成，**仅供参考与安全研究学习，不代表任何检测能力**。以下列出项目在设计各检测探针、跨版本兼容规则及厂商过滤白名单时所借鉴的公开规范、开源项目与社区研究资料，向相关开源作者与维护者致谢。

---

## 一、官方标准规范、内核源码与公开数据集

1. **Google Android Key Attestation 官方仓库与测试规范**
   - 来源：`android/keyattestation`（`roots.json`、`ConstraintConfig.kt`、`Extension.kt` 及公开多机型测试集规范）
   - 借鉴内容：
     - 内置 2016–2026 Google 官方硬件认证根证书 DER SHA-256 指纹（包含 2016/2022 RSA-4096 Root、2019 EC P-384 Root、2025 `Key Attestation CA1` EC P-384、2026 `PQC Key Attestation CA1`）；
     - Android Key Attestation ASN.1 DER 扩展（`OID 1.3.6.1.4.1.11129.2.1.17`）规范、`Tag 724 MODULE_HASH` 位于 `softwareEnforced`（兼容 `hardwareEnforced`）的 VTS 约束、Android ≤ 15 `Tag 709 UnknownPackage` 豁免逻辑，以及 TEE 与 StrongBox 跨代版本号（如 KeyMint 400 vs 300）合法性依据。
2. **AOSP 系统框架、Bionic 与 Keystore2 / KeyMint 参考源码**
   - 来源：`platform/frameworks/base`、`platform/bionic`、`platform/system/security/keystore2`、`platform/system/keymint`、`platform/system/sepolicy`、`platform/system/core/init`
   - 借鉴内容：
     - `frameworks/base/services/core/java/com/android/server/pm/PackageInstallerSession.java`（`MODE_INHERIT_EXISTING` 会话提交前校验路径中对不存在包名与已安装包名返回差异分支的行为边界）；
     - Bionic `libc/bionic/atexit.cpp`（`AtexitArray` 24 字节条目布局与按页大小 `g_pg / 24` 触发的 `recompact()` 阈值）；
     - Bionic `linker/linker_soinfo.h` 与 `LinkerBlockAllocator`（`[anon:linker_alloc]`、`solist_head` 与 16KB 兼容加载模式）；
     - Bionic `system_properties/prop_info.h` 与 `PropertyInfoArea`（`/dev/__properties__/property_info` 二进制头版本校验、`prop_info::serial` 的 `kLongFlag = 1 << 16` 与更新计数位域）；
     - Bionic `SECCOMP_ALLOWLIST_COMMON.TXT` / `SECCOMP_ALLOWLIST_APP.TXT`（Android 13–17 `untrusted_app` 允许与拦截的系统调用边界）；
     - `private/app_zygote.te`（`u:r:app_zygote:s0` 对 `selinuxfs` `check_context`/`compute_av` 的策略定义）与 Stable AIDL 元事务编码（`0x00ffffff` / `0x00fffffe`）。
3. **Linux Kernel 5.10–6.18+（含 Android GKI）子系统源码**
   - 借鉴内容：
     - `fs/erofs/inode.c` & `fs/erofs/dir.c`（Linux 5.3+ `STATX_ATTR_IMMUTABLE | STATX_ATTR_COMPRESSED = 0x14`、无 `STATX_BTIME`、目录块 ASCII 字典序、`sizeof(struct erofs_dirent) == 12` 磁盘条目布局与非对齐尾块字节闭合不变量、`ztailpacking` 对 `st_blocks` 的影响；以及 Linux 6.0 commit `ecce9212d0fd` 引入的逐项 `ctx->pos += 12` 语义与旧版 4.19 回移 / 5.4–5.19 块粒度 `ctx->pos` 语义双兼容）；
     - `kernel/seccomp.c`（`SECCOMP_RET_USER_NOTIF` 经 `wait_for_completion_interruptible()` 调度休眠必增 `current->nvcsw` 主动上下文切换计数，与原生非阻塞 `sys_getpriority`/`sys_setpriority` 形成 1:1 锁步对比）；
     - `fs/stat.c`（Linux 5.8+ `vfs_statx_path` 自动叠加 `STATX_ATTR_MOUNT_ROOT = 0x2000` 使 EROFS 实际 `stx_attributes_mask == 0x2014`；Linux 6.8+ `STATX_MNT_ID_UNIQUE = 0x4000`）；
     - `fs/f2fs/file.c`（`stx_attributes_mask = 0x100874`、`STATX_ATTR_ENCRYPTED` 与 `crtime`）；
     - `fs/namei.c`（`do_renameat2` 中 `old_path.mnt != new_path.mnt -> -EXDEV` 早于 `mnt_want_write -> -EROFS` 的源码执行序）；
     - `fs/exec.c`（`SYSCALL_DEFINE5(execveat)` 中 `getname_flags()` 先于 `do_execveat_common()` `flags` 校验）；
     - `fs/proc/task_mmu.c`（`show_map_vma` 直接读取 `vma->vm_file` 的内核 `inode` 与 `VmFlags`）；
     - `fs/notify/fdinfo.c` & `fs/notify/inotify/inotify_user.c`（`inotify_show_fdinfo` 打印 `inode->i_sb->s_dev = (major << 20) | minor`、底层 `i_ino` 与 `exportfs_encode_fh` `fhandle-bytes`）；
     - `kernel/cgroup/cgroup.c`（`cgroupfs` 活跃子目录 `st_nlink >= 3` 结构特性）；
     - `security/selinux/selinuxfs.c`（`sel_mmap_status` 对越界偏移/多页映射返回 `-EIO` 及 `VM_IO|VM_PFNMAP|VM_DONTEXPAND|VM_DONTDUMP|!VM_MAYWRITE`）；
     - `mm/shmem.c`（`tmpfs` 目录 `BOGO_DIRENT_SIZE = 20` 与 `st_blocks == 0`）。

---

## 二、公开安全社区检测器与误报排除思路借鉴

本项目在设计「跨厂商 OEM 结构白名单」「降噪策略」与「边界探针」时，广泛参考了安全社区已公开讨论的检测方法与历史误报修复案例（未直接复制任何闭源二进制或专有代码）：

- **DuckDetector / NativeTest / Momo / Holmes / ApplistDetector 等社区公开技术讨论**：
  - 借鉴了 `DirtySepolicy`（利用 `AppZygote` 域合法查询 `selinuxfs`）、`__NR_truncate` 超级调用页面行为差异、`SettingsProvider` 与只读系统属性跨通道一致性、以及多系统服务包可见性交叉校验等公开研究思路。
- **`reveny/Android-Native-Root-Detector` 公开 Issue 记录**：
  - 借鉴了 OPLUS ColorOS `/system_ext/*/oplusex/*`、`/product/*` `overlay-overlay` 与 `/mnt/opex` 在量产机上的合法挂载误报案例，提炼出四条件只读 `overlay` 结构白名单。
- **`vvb2060/KeyAttestation` 与 `eltavine/Duck-Detector-Refactoring` 公开仓库与 Issue 记录**：
  - 借鉴了小米设备偶发 `-74 (ATTESTATION_KEYS_NOT_PROVISIONED)`、国行天玑未预置 RKP StrongBox、联发科 KeyMint 3.0 `K_attest` X.509 模板特异行为、三星 Knox / 无 GMS 华为设备根证书差异、RKP `ProvisioningInfo (OID .30)` 判 StrongBox（避免强制 Subject 字样误报）以及 Google 旧根 `f92009e853b6b045` 过期豁免等真实量产机经验。
- **Google 官方 Key Attestation 吊销列表（`https://android.googleapis.com/attestation/status`）与 API 36 `KeyStoreManager` 规范**：
  - 在 `app/src/main/assets/attestation_status_snapshot.json` 内置公开离线 CRL 快照（1,828 条吊销序列号，同步自 2026-12 官方接口），并依据 Android 16/17 公开规范集成 `getSupplementaryAttestationInfo(MODULE_HASH)` 校验。
- **社区贡献与 Issue 提案致谢**：
  - 感谢 **[@QiuVQ67](https://github.com/QiuVQ67)** 在 [Issue #2](https://github.com/mingzun09/Honeypot-Detector/issues/2) 中提出并详尽分析的 Oplus/ColorOS `Settings.Secure.debug_package` 零权限侧载包名记录通道，该通道已于 `v2.5.0` 集成至 `[B16]` 双通道包可见性与侧载审计探针。
- 感谢 **[@QiuVQ67](https://github.com/QiuVQ67)** 在 [Issue #3](https://github.com/mingzun09/Honeypot-Detector/issues/3) 中整理的面向应用列表隐藏模块的三大检测思路（Binder 查询时序分布、`/data/app` 文件系统元数据交叉与外部存储目录残留），经绕过 `PropertyInvalidatedCache` 无缓存优化与反误报自校准后已于 `v2.6.3` 集成至独立探针 `[B17]`（`pkg_visibility_correlator`）。
  - 感谢 **[@QiuVQ67](https://github.com/QiuVQ67)** 在 [Issue #5](https://github.com/mingzun09/Honeypot-Detector/issues/5) 中整理分享的非 Root 跨服务应用可见性侧信道提案与多厂商服务/配置账本清单（检测灵感来源：AppVis），经 AOSP 源码（`LauncherAppsService.java`、`DevicePolicyManagerService.java`、`DeviceIdleController.java`）与实机 `oplus-framework.jar` 核验、零 Hidden API 绕过及防误报优化后，已于 `v2.6.5` 集成至独立探针 `[B18]`（`cross_service_pkg_oracle`）。

---

## 三、研究与分析的开源生态项目清单

在规划 4 大技术域的系统不变量时，重点研究了以下公开开源仓库的公开架构文档、挂载/链接/证书实现机制与 Issue 演进，以便全面理解现代 Android 底层 VFS、Bionic Linker、Keystore2 与内核接口的交互边界：

| 技术域 | 参考研究项目 | 研究聚焦点 |
| :--- | :--- | :--- |
| **TEE / KeyMint / Keystore2** | [JingMatrix/TEESimulator](https://github.com/JingMatrix/TEESimulator) | `keystore2` `lsplt` Hook、`kmr-ta` 双模式（Patch / Generation）、`PURPOSE_ATTEST_KEY`、RKP / StrongBox 行为与 `ReAttest` |
| **TEE / KeyMint / Keystore2** | [ITxiao6666/CustomMyKeymint](https://github.com/ITxiao6666/CustomMyKeymint)（及上游 `qwq233/OhMyKeymint`） | `/dev/binder` 代理转发架构、独立 `keymint` 进程、StrongBox 掩码、Soter 服务伪造与 PIF/本地 RKP 机制 |
| **生物认证硬件密钥协议** | [Tencent/soter](https://github.com/Tencent/soter)（含离线集成 `:soter-core`，BSD-3-Clause，详见 [soter-core/LICENSE](../soter-core/LICENSE)）及 [xiaohuangbo/SoterFixer](https://github.com/xiaohuangbo/SoterFixer) | 官方 `SoterCore`（`CertSoterCore`/`BeforeTreble`/`Treble`）与 `ISoterService` AIDL 协议、RSASSA-PSS ASK/AuthKey/签名导出格式、硬件认证门控规范，以及 SOTER 服务重启/冻结降级行为边界分析 |
| **远端 `system_server` / PMS** | [frknkrc44/HMA-OSS](https://github.com/frknkrc44/HMA-OSS)（及伴生 `aerath-stuff/fgetpriority`） | `system_server` 过滤边界、`SettingsProvider` / `InstallSourceInfo`、AppData Isolation 与 `find_user()` 优先级拦截 |
| **内核 UID / 路径隐藏** | [Rouyashiki/Tosya](https://github.com/Rouyashiki/Tosya) | 内核态 `getpriority` / `find_user`、`stat` / `openat` / `getdents64` 隐藏机制与 `cgroupfs` / ART Profile 跨平面边界 |
| **Zygisk / Bionic Linker** | [HSSkyBoy/NyaZygisk](https://github.com/HSSkyBoy/NyaZygisk) | `YukiPLT`、自定义 Linker、匿名内存映射、`Atexit::scrubFingerprint()`、中性 `memfd` 标签与 `CleanNs` |
| **Zygisk / Bionic Linker** | [Rouyashiki/YukiZygisk](https://github.com/Rouyashiki/YukiZygisk) | 内核级 `execve`/`AT_ENTRY` 入口机制、`YukiLinker`、`YukiPLT` 与子进程 `.text` VMA 重映射 |
| **VFS / 元模块** | [maxsteeel/nomount](https://github.com/maxsteeel/nomount) | 宿主 Superblock 虚拟 inode、`statx` 驱动层属性透传、Direct Backing Fast Path 与目录游标 |
| **VFS / 元模块** | [Hybrid-Mount/meta-hybrid_mount](https://github.com/Hybrid-Mount/meta-hybrid_mount) | OverlayFS + Magic Mount + VFS（`hybridmount.ko` `hm1` 游标）三后端混合路由与 `extra_mount` |
| **VFS / 元模块** | [Rouyashiki/Kagami](https://github.com/Rouyashiki/Kagami) & [Rouyashiki/Kasumi](https://github.com/Rouyashiki/Kasumi) | `overlay` / `magic` / `kasumi` (API 19) 三后端、`kasumi_fop_override` `llseek`/`d_off`、`KASUMI_MAGIC_POS`、合成 `ino`、`SPOOF`/`TARGET` 视野边界与 `inotify` `fdinfo` |
| **VFS / 元模块** | [Tools-cx-app/meta-magic_mount-rs](https://github.com/Tools-cx-app/meta-magic_mount-rs) | 单文件 bind-mount、`tmpfs` 骨架目录与重建符号链接机制、Zygote 预加载映射继承与 `try_umount` |
| **内核 Root 底座** | [tiann/KernelSU](https://github.com/tiann/KernelSU) | `sepolicy` 注入、`try_umount`、`is_appuid` 边界、`resetprop` 与 `app_zygote` 视角 |
| **内核 Root 底座** | [SukiSU-Nova/SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova) | `mount_hide`、`selinux_hide`、`fake_status`、`cpu_spoof`、`version_spoof` 与 LKM 特性开关 |
| **内核 Root 底座** | [bmax121/APatch](https://github.com/bmax121/APatch) | KernelPatch `__NR_truncate (45)` SuperCall、`compat_strncpy_from_user` 在 Linux 6.7 前后的 `nofault` 分界与默认 `exclude=0` |

---

## 四、数据隐私与仓库洁净声明

- 本仓库已通过 `.gitignore` 严格排除本地签名密钥（`keystore/`、`keystore.properties`、`*.jks`）、本地 SDK 路径（`local.properties`）、构建缓存以及任何含真实设备硬件摘要/截图的本地测试数据（`data/`）。
- 文档中提及的验证维度均以抽象机制与通用架构不变量为主，不发布任何个人设备私钥、真实 Keybox 或敏感识别凭证。
