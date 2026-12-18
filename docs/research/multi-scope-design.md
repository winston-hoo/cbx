# CBX 多粒度加密设计：单文件 → 文件夹 → 盘符

> 日期：2026-12-17。接续 `vault-encryption-research.md`。本机实测：Windows 11 家庭中文版，i7-13700H（20 逻辑核），非提升 shell；`cbx/tools/cryptobench` 单线程内存实测见下表。

## 1. 结论

**可行，而且三种粒度可以用同一套“加密容器（Vault）+ 加密核”统起来，差别只在挂载方式和后端存储。**

- **单文件**：就是一个只有 1 个成员的加密容器 / 流式加解密（沿用 CBX1 思路，随机访问场景升级为 CBX2 块格式）。
- **文件夹**：一个“目录型 Vault”——后端目录里每个文件都是密文，挂载到盘符/目录后透明读写；新建和修改即写时加密。
- **盘符/整盘**：同一个 Vault 后端换成一个**卷容器文件**（如 `D:\safe.cbxv`，挂载为 `X:`）或一个**独立分区**（需管理员，等价 VeraCrypt 非系统分区）。卷容器文件方案不需要动任何现有分区，风险最低，是推荐默认。

**速度**：AES-256-GCM 在 AES-NI 下单线程实测 **加密 ~2.0 GB/s、解密 ~1.9 GB/s**（纯内存、1 MiB 分块、含拷贝）；多线程按块并行可叠加，加密核本身不是瓶颈。端到端（WinFsp 挂载盘拷贝）受磁盘、内核拷贝、WinFsp 路径影响，顺序大文件预期 1–3 GB/s；**“数 GB/s”只能对加密核成立，不能直接承诺给资源管理器的拷贝速度**。XChaCha20-Poly1305 无 AES 硬件时作为回退，但实测仅 ~0.6 GB/s。

## 2. 统一模型

```
                ┌──────────────────────────────┐
  CLI / GUI ───▶│ Vault Manager：注册表 + 密钥/策略 │
                └──────────────┬───────────────┘
                               │ open(vault, passphrase)
                               ▼
        ┌─────────────────────────────────────────────┐
        │  Crypto Core（CBX2）：KDF、密钥包裹、分块 AEAD、        │
        │  文件名加密、完整性校验、nonce 管理、并行调度            │
        └──────┬───────────────┬───────────────┬──────┘
               │               │               │
        ┌──────▼─────┐  ┌──────▼──────┐  ┌─────▼──────┐
        │ File Vault  │  │ Dir Vault   │  │ Volume Vault│
        │ 单文件容器   │  │ 目录后端     │  │ 容器文件/分区│
        └────────────┘  └──────┬──────┘  └─────┬──────┘
                               │ WinFsp 挂载    │ WinFsp 挂载
                               ▼               ▼
                           X:\ 或空目录      X:\
```

**核心观点**：三种粒度不是三套产品，而是三种 **backend** + 一种 **Crypto Core** + 三种 **mount 形态**：

| 粒度 | Backend 类型 | 挂载形态 | 适用 |
|---|---|---|---|
| 单文件 | 文件容器（`.cbx`）或直接流式加解密 | 无挂载，按需加/解密 | 单个敏感文件、邮件附件、备份包 |
| 文件夹 | 目录型 Vault（密文文件集合 + 目录元数据） | WinFsp 挂为 `X:` 或空目录 | 项目文件夹、云同步目录 |
| 盘符/整盘 | 卷容器文件（`.cbxv`）或原始分区 | WinFsp 虚拟盘符；分区模式经虚拟磁盘层 | 需要整个盘符体验、应用只认盘符 |

## 3. 加密核与数据格式 CBX2（随机访问）

### 3.1 密钥体系
```
passphrase ──Argon2id(salt 16B, t,m,p)──▶ KEK (32B)
DEK（每个 Vault 随机 32B）──AES-256-GCM/KeyWrap(KEK)──▶ wrapped_DEK
per-file 密钥 = HKDF-SHA256(DEK, file_id || nonce_prefix)   （文件独立性，可随机访问）
文件名加密：AES-SIV(HKDF(DEK,"names"), dir_id, name)          （确定性，防重名探测）
```

### 3.2 文件布局
```
[FileHeader] magic "CBX2" | version | flags | kdf params | salt | nonce_prefix(16B)
             | chunk_size(u32, 默认 1MiB) | plaintext_len(u64) | wrapped_DEK | header_mac
[Chunk 0] [Chunk 1] ... [Chunk N-1]
  chunk_i = AES-256-GCM(KEKfile, nonce = nonce_prefix || u64le(i), pt_i, AAD = file_id || i || final_flag)
```
- **固定分块大小**是随机访问的关键：明文偏移 → 块号 = offset / chunk_size，O(1) 定位。
- 每块加密后长度 = min(chunk_size, remaining) + 16B tag；尾部短块带 `final_flag`。
- nonce 由随机 `nonce_prefix` + 单调块号组成，文件内永不重用；`header_mac` 认证头，防篡改 KDF 参数/长度。
- 写入采用 copy-on-write 到新块位置 / 原地覆盖前先读校验；截断时重写尾块。
- 目录型 Vault 元数据（目录树、名→file_id 映射）本身也加密成一个保留文件，WinFsp 读写时按需加载目录密钥。

### 3.3 为什么用 AES-256-GCM 而不是 XChaCha
本机实测（单线程，512 MiB，1 MiB 分块，纯内存，含拷贝）：

| 算法 | seal | open |
|---|---|---|
| AES-256-GCM | **2.03 GB/s** | **1.93 GB/s** |
| AES-256-CTR（无认证，对照） | 2.20 GB/s | 2.38 GB/s |
| XChaCha20-Poly1305 | 0.61 GB/s | 0.59 GB/s |

AES-GCM 在 x86 AES-NI（甚至 VAES/AVX2）下快 3 倍多且自带认证。**初版设计（CBX1）选 XChaCha 是因为 24 字节 nonce 省事；随机访问分块格式用计数器 nonce 即可，不需要 XChaCha 的大 nonce，直接换 AES-256-GCM 更合适。** 仅在无 AES 指令集的老机器回退 ChaCha20-Poly1305。

### 3.4 并行与吞吐
- 块独立 → 可无锁并行加密/解密：一个 IO 请求按块分片，并行 `seal/open` 后合并；GCM 的 GHASH 与 CTR 可流水。
- 多线程实测空间：2 GB/s × 核数（实际受内存带宽约 20–40 GB/s 限制），加密核足以喂饱 NVMe。
- WinFsp 侧：`mount.SetCapReaddirPlus(true)`、大读写缓冲（`SetMaxRead/Write` 到 1 MiB+）、`SetCapCaseInsensitive`、尽量零拷贝；禁用不必要的 `flush` 阻塞。
- 端到端预期：顺序读/写大文件 = min(磁盘带宽, WinFsp 路径带宽, 加密核带宽)；4K 随机小 IO 受 WinFsp 元数据开销主导，需缓存目录项与文件头。

## 4. 三种粒度如何落地

### 4.1 单文件（无挂载）
- 小文件：流式 CBX1 兼容（单块或分块），`cbx encrypt/decrypt` 命令。
- 大文件随机访问：改用 CBX2 格式，支持 seek 读写单块，不必整文件解密。

### 4.2 文件夹（目录型 Vault）
- 用户选一个目录作为后端（如 `D:\Vaults\work`），格式：
  ```
  work/
    cbxvault.json      明文小文件：版本、vault id、salt、wrapped DEK、元数据位置（不含密钥）
    meta.cbx           加密的目录树/名映射/属性
    blobs/<file_id>.cbx  每个原始文件一个密文文件（或每文件多块）
  ```
- 挂载：`cbx mount work X:`；WinFsp 实现 `FileSystemInterface`（Getattr/Readdir/Open/Read/Write/Truncate/Rename/Unlink/Mkdir/Rmdir 等）。
- 新建文件 → 立即生成随机 per-file 密钥并加密 Header；写入 → 按块加密落盘；关闭后可异步刷盘。旧明文文件迁移策略：后台队列按文件加密并替换（可断点续传、失败回滚），或首次挂载前一次性迁移。
- 也可“镜像模式”：加密目录与明文目录 1:1 对应，明文删除后密文保留。

### 4.3 盘符 / 整盘（卷型 Vault）
- **容器文件（推荐，零分区风险）**：`cbx create-volume X:\safe.cbxv 100G`，内部是一个虚拟 NTFS 卷（或 CBX2 平面卷，支持任意大小文件），WinFsp 挂载为 `X:`。创建是 O(1)（稀疏或按需增长），写入即加密。
- **原始分区（管理员，高风险）**：对整个非系统分区做原地加密（与 VeraCrypt “Encrypt a non-system partition/drive” 同类），需要管理员 + 虚拟磁盘驱动/过滤驱动；直接磁盘驱动开发超出 Go+WinFsp 安全范围，基线应复用 VeraCrypt/磁盘层，而非自研裸盘驱动。
- **系统盘 C:**：不做自研，直接交给 BitLocker/硬件自加密；Home 版无管理接口，不强行支持。

## 5. 管理员权限说明清单

> 当前会话进程仍是标准令牌（`IsInRole(Administrator)` 返回 False），以下操作需要**以管理员身份运行**（UAC 提权或管理员终端）。

| # | 操作 | 为什么需要 | 命令/示例 | 必需? |
|---|---|---|---|---|
| 1 | 安装 WinFsp（内核驱动 + Launcher 服务） | 用户态文件系统挂载盘符的内核接口 | `msiexec /i winfsp-<ver>.msi /qn`（管理员）；服务名 `WinFsp`、`WinFsp.Launcher` | 文件夹/盘符模式必需；单文件模式不需要 |
| 2 | 卸载/升级 WinFsp | 驱动服务注册/替换 | `msiexec /x {ProductCode}` | 否 |
| 3 | 安装/运行自研挂载程序（普通用户） | WinFsp 挂载本身通常不要求管理员 | `cbx mount D:\Vault X:` | — |
| 4 | 挂载为开机自启服务 | 启动前解锁 / 系统服务 | `sc create CBXVault binPath= "..." start= auto` | 可选 |
| 5 | 原始分区原地加密 / 虚拟磁盘卷 | 直接读写磁盘扇区、创建/格式化卷 | `diskpart`、`mountvol`、`New-VHD -Path X:\vol.vhdx -SizeBytes ... -Dynamic` | 仅“原始分区”模式 |
| 6 | BitLocker / 设备加密 | 卷级加密管理 | `manage-bde -status`、`Enable-BitLocker` | 可选，系统盘 |
| 7 | 计划任务自动挂载（登录/开机） | 以 SYSTEM 运行 | `schtasks /create /tn "CBXVault" /tr "..." /sc onlogon /ru SYSTEM` | 可选 |
| 8 | 定义 Defender 排除目录 | 防止实时扫描解密临时文件影响性能 | `Add-MpPreference -ExclusionPath "X:\"` | 可选（不建议对加密容器排除） |
| 9 | 写程序目录（Program Files）与注册表 Uninstall 键 | 安装包/卸载信息 | 安装器提权即可 | 安装时 |
| 10 | 内存/凭据保护（可选） | DPAPI 机器级 `CryptProtectData` 需用户上下文；不强制 | — | 否 |

**安全注意**：管理员并不等于能读加密数据——我们的设计应让管理员也无法越过口令读取；但同时要声明：挂载状态下的明文、同用户进程、管理员调试器可见，这不是“防本机管理员”。DPAPI 记住密钥会绑定当前 Windows 账户，换账户/重装后失效。

## 6. 威胁模型与边界
- 保护对象：设备丢失/被离线拆盘读取、云同步盘/备份介质泄漏、跨用户共享目录。
- 不防：已登录会话内的恶意进程、键盘记录器、屏幕捕获、管理员内存转储。
- 元数据：文件数量、大小、修改时间、目录结构（目录型 Vault 可全加密文件名，但大小/数量仍可推断；可用 padding 缓解）。
- 系统残留：页面文件、休眠、缩略图/索引器缓存、回收站、应用崩溃转储、SSD 的 TRIM/磨损均衡；加密盘内的删除不等于物理擦除。
- 恢复：口令丢失=永久丢失；必须支持恢复密钥/双口令；密钥轮换需重包裹 DEK（快）或全量重加密（慢）。
- 崩溃一致性：每块写完后再更新元数据指针；用日志/COW 保证掉电不损坏卷；挂载时校验 header。

## 7. 分阶段路线
- **P0（1–2 天）**：CBX2 格式定义 + 加密核（AES-256-GCM 分块、Argon2id、HKDF、文件头）+ 单文件随机访问 + 单元测试/参考向量。
- **P1（3–5 天）**：WinFsp 目录型 Vault 只读 + 读/建/删文件 + 文件名加密；本机挂载冒烟。
- **P2（3–5 天）**：写时加密、随机写、截断/重命名、崩溃一致性、性能基准（顺序/随机/小文件）。
- **P3**：卷容器文件 `.cbxv` 挂盘符；后台迁移已有明文；CLI 完善。
- **P4**：GUI（托盘、资源管理器右键“加密此文件夹”、挂载盘符）、恢复密钥、密钥轮换。

## 8. 已实测数据与工具
- `cbx/tools/cryptobench/main.go`（已编译 `cryptobench.exe`）输出：
  ```
  AES-256-GCM                  seal 2.03 GB/s   open 1.93 GB/s
  AES-256-CTR (no auth)        seal 2.20 GB/s   open 2.38 GB/s
  XChaCha20-Poly1305           seal 0.61 GB/s   open 0.59 GB/s
  ```
- 机器：i7-13700H，当前非管理员会话；WinFsp 未安装。
