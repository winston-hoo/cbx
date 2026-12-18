# 加密工具路线调研：按文件 / 文件夹 / 盘符的“快速加密”

> 日期：2026-12-17。本机实测：Windows 11 家庭中文版（EditionID = CoreCountrySpecific，Build 26100），当前账号**非管理员**（`manage-bde`、`Get-Volume`、`fsutil fsinfo` 均返回“拒绝访问”）；C: 400GB（剩 75.8GB）、D: 551.6GB（剩 243.9GB）；未安装 WinFsp / Dokany / VeraCrypt / Cryptomator。旧的 cbx 单文件工具代码仍在 `cbx/`，本调研不依赖它。

## 0. 结论先行

“快速加密”必须拆成三个不同的指标，很多宣传把三者混在一起：

| 指标 | 含义 | 能否做到“瞬间” |
|---|---|---|
| **启用等待** | 用户点下“加密”后要等多久才能继续用 | 可以 O(1)：新建空容器、写时加密的新文件、只迁移已关闭的文件 |
| **存量转换** | 已有明文数据被改写成密文 | **不可能**：每个有明文的字节都必须被读、被重写，耗时 ∝ 已用数据量 |
| **后续读写吞吐** | 日常在加密卷/目录里读写快不快 | 取决于加密层位置，通常 AES-NI 下接近原生 |

关键判断：**“对已有文件夹/盘符一键瞬间完成全量加密”在物理上不成立**；能成立的是：
1. **写时加密（透明文件系统层）**：新建/修改的文件落盘即密文，用户等待为 0；旧文件走后台迁移或由用户选择是否转换。
2. **空容器 / 空卷 O(1) 创建**：先加密一个空容器，再把数据搬进去；搬多少花多少时间。
3. **卷级“仅加密已用空间”**：BitLocker 的 used-space-only 模式只处理已分配簇，比全盘快，但仍有转换时间，且不适合已用久的老盘。
4. 硬件自加密盘（OPAL/SED）：对整盘做 PSID reset 是瞬时的，但那是清空数据，不是加密已有数据。

Windows 平台的三条现实约束：
- **BitLocker 管理**只有 Pro/Enterprise/Education 有；Home 只有 OEM 的“设备加密”（自动、粗粒度、需 TPM + Secure Boot + Microsoft 账户）。（[Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/5855684/unable-to-enable-bitlocker-on-windows-home-edition)、[Device Encryption in Windows](https://support.microsoft.com/es-ES/Windows/Security/encryption/device-encryption-in-windows)）
- **EFS** 在 NTFS 上透明加密文件/文件夹，但同样只在 Pro 及以上可用（Home 版 `cipher /e` 返回不支持）。（[Microsoft Q&A](https://learn.microsoft.com/en-ca/answers/questions/4316921/error-on-cipher-command)）
- 用户态文件系统（WinFsp / Dokany）在 Windows 上需要内核驱动，**安装驱动需要管理员权限**。如果坚持不装驱动、不占盘符，只能做“文件级加解密/加密容器文件”，没有透明文件夹。

## 1. 粒度 × 机制 总览表

| 方案 | 粒度 | 新数据加密时机 | 已有数据如何处理 | 管理员权限 | 明文是否离开加密层 | 说明 |
|---|---|---|---|---|---|---|
| BitLocker（Pro+） | 盘符/卷 | 驱动层实时 | 后台按簇转换（可 used-space-only） | 是 | 在卷内，卷外密文 | 与系统集成最好，Enter 盘、根卷、权限统一 |
| 设备加密（Home） | 系统盘/固定盘 | 自动 | 自动 | OEM 安装时已启用 | 是 | 不可定制 choose-only / 不可按需管理密钥 |
| EFS（Pro+） | 文件/文件夹 | 写时自动 | `cipher /e` 递归转换 | 通常需（或管理策略） | 仅 NTFS 上密文，拷贝出 NTFS 会变明文 | 依赖用户证书，重装/换账户需导出证书否则丢数据 |
| VeraCrypt 容器文件 | 加密容器文件 | 写时 | 先建空容器再复制；无“原地加密已有目录” | 装驱动/写卷需管理员 | 容器内 | 有开源审计，Home 可用 |
| VeraCrypt 非系统分区 | 盘符/分区 | 写时 | 可原地加密整分区（需管理员，耗时∝数据量） | 是 | 分区内 | 适合 D: 数据盘，不适合 C: 系统盘 |
| Cryptomator / cppcryptfs / gocryptfs | 文件夹（保险箱） | 写时按文件加密 | 需把文件放进保险箱 | 装 WinFsp/Dokany 需管理员 | 挂载盘内 | 只加密文件内容与文件名，适合加密目录 |
| 自研 VFS（WinFsp/Dokany + 自定义格式） | 文件夹映射为盘符 | 写时 | 可做到“新建即密文 + 旧文件后台迁移” | 安装驱动需管理员 | 挂载盘内 | 完全可控，能复用现成的 CBX1 块加密格式 |
| fscrypt（Linux） | 目录 | 写时 per-dir key | 无原地转换 | 是（内核 5.x+） | 目录内 | Windows 无等价内核接口，仅作参考 |

## 2. 为什么“瞬间加密已有数据”不可能——以及哪些手法能做到“用户感知瞬间”

1. **物理下限**：加密一个 100GB 已用卷，至少要把 100GB 明文读出并写回密文；NVMe + AES-NI 下也要数十秒到数分钟，机械盘或老旧 SSD 更久。任何声称“鼠标一点，旧文件瞬间全部变密文”的软件，要么在后台慢慢迁，要么只是加了权限/改了文件头。
2. **空容器 O(1)**：VeraCrypt 可以创建一个动态（稀疏）NTFS 容器，物理大小随写入增长，创建几乎是瞬时的；代价是（官方明确提醒）性能明显低于常规卷、可判断哪些扇区未用，且宿主磁盘空间不足时会损坏卷；删除文件后物理大小不会缩回。（[VeraCrypt 创建新卷](https://veracrypt.io/zh-cn/Creating%20New%20Volumes.html)）
3. **写时加密**：文件系统过滤/用户态文件系统在写入瞬间完成加密，用户不等待；只保护“进入加密层之后”的数据。对已有目录可以先“标记为新文件加密、旧文件迁到后台队列”或“分目录一次迁完”。
4. **卷级快速模式**：BitLocker `-UsedSpaceOnly` 只加密已分配的簇并“跳过”未写到过数据的簇——因为空簇是刚格式化的零，不是明文。对**全新盘**很快；对**已用过的盘**，未分配簇可能残留旧明文（SSD 的 TRIM 也只能缓解），安全做法仍是 `-full`（`-full` 在 Cloud & 文档里正是强制全盘加密的参数；PowerShell 对应 `-UsedSpaceOnly $false`）。（[manage-bde on](https://learn.microsoft.com/sv-se/Windows-server/administration/Windows-commands/manage-bde-on)、[用法示例](https://www.volcengine.com/article/72660)）
5. **硬件自加密盘**：整盘 OPAL SED 的“secure erase”是瞬时的，但它不是加密已有数据。

## 3. 各方案细节与命令

### 3.1 BitLocker / 设备加密（盘符级）
```powershell
# 仅 Pro/Enterprise/Education。设置恢复密钥与加密模式（示例盘 D:）
manage-bde -on D: -usedspaceonly -encryptionmethod XtsAes256 -RecoveryKey F:\RecoveryKeys -RecoveryPassword -skiphardwaretest
# 管理/查看状态
manage-bde -status D:
manage-bde -protectors -add D: -RecoveryPassword   # 生成恢复密码（务必抄下/备份）
manage-bde -pause D: ; manage-bde -resume D:      # 暂停/继续
manage-bde -off D:                                # 解密（后台耗时 ∝ 数据量）
```
- Home 版没有 BitLocker 管理入口（`manage-bde` 报权限/组件不可用），只有设置→隐私与安全的“设备加密”；它通常要求 TPM 2.0、Secure Boot、Microsoft 账户登录并会自动把恢复密钥托管到账户，不加密外接/USB 盘。（[Microsoft Q&A 家庭中文版是否可以用 BitLocker](https://learn.microsoft.com/zh-cn/answers/questions/4101186/bitlocker)）
- 优点：卷内所有读写无需改动应用即可透明加密；缺点：粒度是整卷，无法“只加密这个文件夹”，且启用/解密有后台转换期。

### 3.2 EFS（文件/文件夹级）
```cmd
cipher /e /s:C:\Secret      :: 加密目录及子目录文件
cipher /d /s:C:\Secret      :: 解密
cipher /c C:\Secret\file.txt :: 查看加密者/恢复代理
certutil -backupKey -f C:\Backup\efs.pfx   :: 备份 EFS 证书和私钥（必须！）
```
- 透明、支持随机访问、按 NTFS 文件加密；Home 版不能用。
- 致命点：密钥绑定用户证书，重装系统/换账户/证书丢失 = 数据无法解密，必须导出备份；把文件复制到 FAT/网络盘会解密为明文；管理员也默认不能直接读（除非是恢复代理）。

### 3.3 VeraCrypt（容器 / 数据分区）
```
# 挂载加密容器或已加密分区（需要已安装 VeraCrypt 并以管理员运行）
VeraCrypt.exe /v TARGET_VOLUME /l DRIVE_LETTER /p PASSWORD /q
# 全部卸载
VeraCrypt.exe /d /q
# 原地加密已有非系统分区（GUI 向导：Encrypt a non-system partition/drive），耗时 ∝ 分区数据量
```
（[VeraCrypt 命令行](https://veracrypt.io/zh-cn/Command%20Line%20Usage%20for%20Windows.html)、[UBC 操作说明](https://privacymatters.ubc.ca/encrypt-my-devices/veracrypt)）
- 不开源问题：VeraCrypt 开源且有独立审计历史；对已有文件夹要“搬进去”，没有把普通目录一键原地变密文的官方功能。

### 3.4 目录保险箱（Cryptomator 等，WinFsp/Dokany）
- 原理：一个加密目录（保险箱）→挂载为一个盘符或文件夹，挂载内文件名是明文、读写透明；落盘时按文件分块加密（Cryptomator：每 32KiB 一块 AES-GCM，每文件独立内容密钥）。[Cryptomator 加密文档](https://docs.cryptomator.org/security/vault/)
- Windows 实现：Cryptomator 用 WinFsp（推荐）或 FUSE；cppcryptfs 用 Dokany；gocryptfs 原生面向 Linux/macOS。
- 优点：文件夹粒度，云同步友好，加密后“单文件泄漏”粒度小；缺点：挂载依赖驱动/服务，挂载期内明文对同会话进程可见；大量小文件性能差于原生。
- 论文实测 WinFsp 与 Dokany 在 VFS 场景下相对原生性能约 51% 与 20%（[Secure File Systems for DLP, IEEE 2022](https://ieeexplore.ieee.org/document/9820170)；社区也有 WinFsp 下性能/兼容性投诉，例如 [Cryptomator 社区](https://community.cryptomator.org/t/winfsp-doubels-the-data-that-gets-encrypted/13804)）。WinFsp 为 GPLv3 + 开源豁免，闭源商用需单独授权（[WinFsp 许可](https://winfsp.dev/com/)）。

## 4. 推荐路线：自研“加密保险箱”VFS（纯 Go，复用 CBX1 格式）

这是最符合你“新建/修改文件立即加密、旧文件不等”的诉求，也避开 Home 版没有 BitLocker/EFS 的坑。

- **技术选型**：Go + `winfsp/cgofuse`（`CGO_ENABLED=0` 的 !cgo 构建，Windows 下只需装 WinFsp，不需要 gcc）。也有纯 Go 的 WinFsp 绑定方案，但 cgofuse 是官方维护最成熟的。本机已有 Go 1.27.5，当前账号非管理员，安装 WinFsp 驱动需要一次管理员授权。
- **两种模式**：
  1. **保险箱模式**：用户选一个目录作为“保险箱后端”（磁盘上全是密文文件），工具挂成 `X:` 或空目录；Explorer/应用在 `X:` 里读写即透明加解密。
  2. **盘符模式**：把一个分区/目录映射为盘符；新写入全部加密。**已存在**的明文可按策略：a) 进入挂载前整体加密（一次性等待），b) 挂载后按文件后台迁移（打开时明文、关闭时写回密文），c) 只加密已标记文件。
- **格式**：沿用 CBX1 的 XChaCha20-Poly1305 + Argon2id + HKDF 体系，改成**随机访问友好**：
  - 固定 `chunk_size`（64KiB 或 1MiB），每文件独立内容密钥，文件头加密保存内容密钥与原始长度；
  - 每块 nonce 用非重用计数器 + 文件随机前缀，AAD 绑定文件 ID + 块号，防块交换/重放；
  - 目录/文件名：每个目录一个目录密钥，文件名用 AES-SIV 加密（防重名探测），子目录用 `dir_id = HMAC/SHA256(DIRKEY, name)` 隐藏层级；
  - 写时合并：小文件整块加密，大文件只重加密被修改的块；截断/尾部要写回真实长度并加密填充。
- **密钥管理**：口令 → Argon2id → 主密钥 → 每文件密钥；可选 DPAPI 包裹的“记住密钥”实现登录后免输入。强调：口令无法恢复 = 数据丢失，必须给“恢复密钥”导出/导入流程。
- **性能要点**：WinFsp 下顺序大文件瓶颈在拷贝路径而非加密（AES-NI/XChaCha 多 GB/s 级）；小文件与元数据操作是弱项，需要元数据缓存、目录列表缓存、预读/写合并。
- **安全边界（必须写进 UI 提示）**：
  - 挂载状态下，任何同用户进程/管理员都能读明文；这不是“防本机木马”，而是“防设备丢失/离线读取/云盘泄漏”。
  - 页面文件、休眠文件、缩略图缓存、回收站、临时文件可能留下明文副本；加密卷内删除不能保证 SSD 物理擦除。
  - 卷外加密文件名只保护文件名，文件大小/数量/修改时间默认仍可见（可对齐填充来缓解）。
  - 恢复密钥/口令管理是最大风险面：丢了就是永久丢失，泄露就是全盘泄露。

**MVP 建议范围（先做小）**：保险箱模式（目录 ↔ 盘符）+ 新文件写时加密 + 文件内容随机读写 + 文件名加密 + 口令派生 + 单元测试向量（可直接复刻 CBX1 的测试框架）。存量明文迁移作为第二阶段。

## 5. 如果只想最快落地（不写代码）

- 只要 D: 这类**数据盘整盘保护**且能升 Pro：BitLocker `-usedspaceonly`（新盘）/ `-full`（老盘），配恢复密钥托管。
- 只要**某一个文件夹**保护、不想升级系统：VeraCrypt 容器或 Cryptomator 保险箱，把敏感文件放进去；首次放入耗时 ∝ 数据量，之后写入实时加密。
- 只要**个别文件**加密，接受手动操作/脚本调用：沿用现有的 cbx 单文件加解密（不透明、无挂载、但零驱动依赖，任何 Windows 版本、任何账号都能用）。

## 6. 需要你拍板的三个问题

1. 目标粒度：整盘（D:）还是“某个文件夹”还是“所有盘符默认新文件加密”？
2. 是否允许安装 WinFsp 内核驱动（需要管理员）？不允许的话只能走容器/手动文件加密。
3. 已有明文数据的策略：接受首次一次性迁移（等），还是要求新文件立即加密、旧文件后台/按需迁移？

## 参考来源
- [Microsoft Q&A：Windows Home 无 BitLocker 管理](https://learn.microsoft.com/en-us/answers/questions/5855684/unable-to-enable-bitlocker-on-windows-home-edition)
- [Microsoft Support：Device Encryption in Windows](https://support.microsoft.com/es-ES/Windows/Security/encryption/device-encryption-in-windows)
- [Microsoft Q&A：家庭中文版设备加密说明](https://learn.microsoft.com/zh-cn/answers/questions/4101186/bitlocker)
- [Manage-bde on（含 usedspaceonly / encryptionmethod）](https://learn.microsoft.com/sv-se/Windows-server/administration/Windows-commands/manage-bde-on)
- [BitLocker 默认 used-space-only 的说明](https://www.volcengine.com/article/72660)
- [VeraCrypt 创建新卷（动态容器代价）](https://veracrypt.io/zh-cn/Creating%20New%20Volumes.html)
- [VeraCrypt Windows 命令行](https://veracrypt.io/zh-cn/Command%20Line%20Usage%20for%20Windows.html)
- [Cryptomator Vault Cryptography](https://docs.cryptomator.org/security/vault/)
- [WinFsp 许可与商业授权](https://winfsp.dev/com/)
- [cgofuse（Windows !cgo 构建说明）](https://pkg.go.dev/github.com/winfsp/cgofuse@v1.6.0)
- [IEEE 2022：WinFsp / Dokany VFS 性能对比](https://ieeexplore.ieee.org/document/9820170)
- [Windows User-Mode Filesystem + DPAPI 方案讨论](https://learn.microsoft.com/en-sg/answers/questions/5549164/is-there-a-way-to-create-a-new-encrypted-drive-or)
