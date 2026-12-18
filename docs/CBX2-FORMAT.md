# CBX2 文件格式规范 v2

CBX2 是 CBX 为「可随机访问 + 恢复密钥」设计的容器格式：固定 360 字节头（带密钥槽表与头 MAC）+ 认证加密的元数据区 + 固定步长的认证加密数据块。数据块使用 AES-256-GCM，口令使用 Argon2id 派生。

与 CBX1（XChaCha20-Poly1305 顺序流，见 `FORMAT.md`）相比，CBX2 的主要差异：

| 项目 | CBX1 | CBX2 |
|---|---|---|
| 头部 | 60 字节 | 360 字节（含 4 个密钥槽） |
| 认证加密 | XChaCha20-Poly1305 | AES-256-GCM（12 字节 nonce，16 字节 tag） |
| 密钥管理 | 口令直接派生 | 每文件随机 DEK，口令/恢复密钥分别包裹 DEK |
| 随机访问 | 顺序流 | 固定步长块，O(1) 定位，`ReadAt` / `WriteAt` / `Truncate` |
| 恢复机制 | 无 | 256-bit 恢复密钥 + 落盘恢复记录（默认开启） |

## 1. 文件布局总览

```
+--------------------------------------------------------------+
| 固定头 360 字节（见 §2，含 4 个密钥槽与头 MAC）              |
+--------------------------------------------------------------+
| 元数据 nonce 12 字节                                         |
+--------------------------------------------------------------+
| 元数据密文 MetaLen 字节（默认 4096，含 16 字节 tag）         |
+--------------------------------------------------------------+
| 数据块 0 记录（Nonce 12 + Ciphertext ChunkSize + Tag 16）    |
+--------------------------------------------------------------+
| 数据块 1 记录                                                |
+--------------------------------------------------------------+
| ...                                                          |
+--------------------------------------------------------------+
| 数据块 N-1 记录（最后一块同样占满 ChunkSize + 28 字节）      |
+--------------------------------------------------------------+
```

- 所有多字节整数均为**小端**。
- `DataOffset = 360 + 12 + MetaLen`，默认 `360 + 12 + 4096 = 4468`。
- 每条块记录步长 `Stride = ChunkSize + 28`（12 字节 nonce + ChunkSize 密文 + 16 字节 tag），**包括最后一块**，以便 `ReadAt`/`WriteAt` 始终 O(1) 定位、块永不移动。
- 明文长度 `PlainSize`：空文件为 0，此时**没有**块记录，文件总长为 `DataOffset`。
- 块数 `Chunks = ceil(PlainSize / ChunkSize)`（`PlainSize == 0` 时 0）。
- 文件精确大小 `FileSize = DataOffset + Chunks * (ChunkSize + 28)`；打开时文件大小必须与头部推出的布局完全一致，否则视为损坏（`ErrAuth`）。

## 2. 固定头（360 字节）

| 偏移 | 长度 | 字段 | 说明 |
|---:|---:|---|---|
| 0 | 4 | Magic | ASCII `"CBX2"` |
| 4 | 1 | Version | 固定 `2` |
| 5 | 1 | Flags | 固定 `0`（保留，非 0 拒绝） |
| 6 | 1 | KDFID | `1` = Argon2id（唯一支持值） |
| 7 | 1 | AEADID | `1` = AES-256-GCM（唯一支持值） |
| 8 | 16 | FileID | 每文件随机 ID；同时作为各类 HKDF 的 salt 与 AAD 前缀 |
| 24 | 16 | Salt | 口令派生用随机盐（恢复密钥槽不使用它） |
| 40 | 4 | ArgonTime | Argon2id 迭代次数 t，合法范围 1..10 |
| 44 | 4 | ArgonMem | Argon2id 内存 KiB，合法范围 8192..1048576 |
| 48 | 1 | ArgonPar | Argon2id 并行度 p，合法范围 1..4 |
| 49 | 3 | Reserved | 必须全 0 |
| 52 | 4 | ChunkSize | 明文块大小，合法范围 64 KiB..64 MiB，默认 1 MiB |
| 56 | 8 | PlainSize | 明文总字节数 |
| 64 | 4 | MetaLen | 元数据密文长度，合法范围 16..4128（16 + MaxMetaPlainLen 4096） |
| 68 | 1 | SlotCount | 已用密钥槽数，合法范围 1..4 |
| 69 | 3 | Reserved2 | 必须全 0 |
| 72 | 256 | Slots | 4 个 64 字节密钥槽（见 §3） |
| 328 | 32 | MAC | 头部 MAC（见 §5） |

`Slots` 区偏移：槽 i 位于 `72 + i*64`。

头部校验分两层：
- `format.Decode` / `Header.Validate` 校验结构（magic、版本、算法 ID、KDF 参数范围、保留位为 0、ChunkSize/MetaLen 范围、槽数量与类型、未用槽全 0），不验证 MAC。
- 真正可信的头部字段只在 `vault.Open` 验证了密钥槽解包与头 MAC 之后才被使用。

## 3. 密钥槽（64 字节 / 槽）

```
+------+----------+--------------------+-------------------------------+
| Type | Reserved | WrapNonce (12 B)   | WrappedDEK (48 B = 32 + 16)   |
| 1 B  | 3 B      |                    |                               |
+------+----------+--------------------+-------------------------------+
```

| 槽类型 | 值 | 含义 |
|---|---:|---|
| Unused | 0 | 未用槽必须整槽全 0 |
| Password | 1 | 口令槽（slot 0 恒为此类型） |
| Recovery | 2 | 恢复密钥槽（可选，slot 1） |

规则：
- 已用槽（`i < SlotCount`）类型只能是 1 或 2，且同类型最多一个；保留字节必须为 0。
- `WrappedDEK` 是该文件随机 DEK（32 字节）在 KEK 下的 AES-256-GCM 密文 + 16 字节 tag，nonce 为槽内 `WrapNonce`。
- 槽 AAD 为 26 字节：`"CBX2 slot"`(9) ‖ FileID(16) ‖ Type(1)。
- 默认实现生成两个槽：slot 0 口令槽，slot 1 恢复密钥槽。禁用恢复（`--recovery=false`）时只有 slot 0。

## 4. 密钥派生

设 `HKDF(salt, ikm, info) = HKDF-SHA256(ikm, salt, info, 32 bytes)`。

1. **DEK**：每个容器随机 32 字节（`crypto/rand`）。
2. **口令 KEK**：`master = Argon2id(password, Salt, t=ArgonTime, m=ArgonMem KiB, p=ArgonPar, 32)`；`KEK_pw = HKDF(salt=Salt, ikm=master, info="CBX2 slot password")`。
3. **恢复 KEK**：`KEK_rec = HKDF(salt=FileID, ikm=recoveryKey, info="CBX2 slot recovery")`；不走 Argon2id（恢复密钥是 256-bit 随机数）。
4. **包装**：`WrappedDEK = AES-256-GCM-Seal(KEK, WrapNonce, DEK, AAD=wrapAAD(FileID, Type))`。
5. **从 DEK 派生的子密钥**（salt 均为 FileID）：
   - 数据加密键 `K_enc = HKDF(salt=FileID, ikm=DEK, info="CBX2 data")`
   - 元数据键 `K_meta = HKDF(salt=FileID, ikm=DEK, info="CBX2 meta")`
   - 头 MAC 键 `K_hdr = HKDF(salt=FileID, ikm=DEK, info="CBX2 header")`

所有中间密钥在使用后清零（`wipe`）。

## 5. 头部 MAC 与 AAD

- **头 MAC**：`MAC = HMAC-SHA256(K_hdr, raw[0:328])`，覆盖头部前 328 字节全部字段（魔数到 4 个槽）。
- **元数据 AAD**（25 字节）：`"CBX2 meta"`(9) ‖ FileID(16)。
- **块 AAD**（35 字节）：`"CBX2 chunk"`(10) ‖ FileID(16) ‖ uint64 LE 块序号(8) ‖ final(1，最后一块为 1)。`final` 标记保证最后一块与满块不可互换，序号保证块不可重排或复制。
- **槽 AAD**（26 字节）：见 §3。

## 6. 元数据区

- 位于偏移 360：12 字节 nonce + `MetaLen` 字节密文。
- 明文是 JSON `Meta`，结构 `{"v":2,"name":"...","size":N,"mtime":UNIX秒}`，用空格填充到 `MetaLen - 16` 字节后以 `K_meta` 做 AES-256-GCM。默认 `MetaLen = 4096`，明文字段固定 4080 字节，因此数据区偏移恒定，支持原地增长/缩小。
- 打开时要求解密成功、JSON 可解析、`v == 2`、`meta.size == PlainSize`（头部字段），否则 `ErrAuth`。
- 元数据内容（原文件名 `name`、mtime）仅持有口令或恢复密钥者可读；`inspect2` 不带凭据时只显示公共头。

## 7. 数据块区

- 每块记录：`Nonce(12) ‖ Ciphertext(ChunkSize) ‖ Tag(16)`，步长固定。
- 加密时明文**总是**填充到 `ChunkSize`：最后一块不足部分补 0x00，因此密文长度恒定；读取方按 `PlainSize` 截断有效数据。
- 空文件不写任何块记录。
- 每块 nonce 随机 12 字节，`Seal` 输出覆盖整块密文 + tag。
- 读取校验：块序号越界、AEAD 失败、解密后长度不等于 `ChunkSize`、文件长度与布局不符，一律返回 `ErrAuth`（不区分「口令错」「恢复钥错」「文件被篡改/截断」）。
- `Verify()` 逐块解密认证但不产生明文输出。
- 随机访问写（`vault.Writer`，仅针对常规文件 `*os.File`）：
  - `NewWriter(f, password, opts)` 按 `opts.Meta.Size` 预创建容器，所有块记录先以加密全 0 初始化，磁盘上不存在未认证的「空洞」。
  - `WriteAt(p, off)` 支持跨块写入与扩展文件（扩展时新块填 0 再写入）；`Truncate(newSize)` 支持增长与缩小；每次修改后重写头（新 nonce、新 MAC、新元数据密文）。
  - 被覆盖或截断的块重新加密时使用新 nonce。
  - 写完后 `Close()`，重新用 `Open` 或 `OpenWithRecovery` 打开即可校验和读取。

## 8. 加密流程（`vault.Encrypt`）

1. 校验 KDF 档位与 ChunkSize；生成随机 `FileID`、`Salt`、`DEK`；如启用恢复再生成 256-bit `recoveryKey`。
2. 派生并写入口令槽（slot 0）、恢复槽（slot 1，如启用）。
3. 派生 `K_enc`、`K_meta`、`K_hdr`。
4. 用初始 `Meta`（`Size` 取 `opts.Meta.Size`，未知为 0）封元数据、封头（此时 `PlainSize` 为猜测值），写出头 + 元数据区并 flush。
5. **若 `opts.Recovery` 为真**：调用 `recovery.Save` 把恢复记录原子、持久化地写入恢复目录（写临时文件 → `fsync` → rename 到位；目录不存在则创建，权限 0700）。**写失败则整个加密中止**（不产生数据块）；之后任何步骤出错都会 `DeleteRecord` 回滚已写记录。
6. 顺序读取输入，按块加密写出；若实际读完的字节数与初始猜测不同，重新封元数据与头并回写文件开头。
7. 返回 `Result{Meta, Header, HasRecovery, RecoveryKey, RecoveryFile, RecoveryDir}`；调用方用后应 `Result.Wipe()` 清零内存中的恢复密钥。

**关键时序保证**：恢复记录在**第一个明文块被加密之前**就已 `fsync` 落盘；加密若在之后失败，记录会被清理，不会留下无主记录。

## 9. 解密 / 验证流程

1. 读 360 字节头并 `format.Decode` 结构校验；按头计算布局，要求实际文件大小与 `FileSize` 完全一致。
2. 按槽类型找槽（口令槽或恢复槽）。
3. 口令槽：`KEK = passwordKEK` ；恢复槽：`KEK = recoveryKEK(recoveryKey, FileID)`。
4. 用槽 nonce + AAD 解开 `WrappedDEK` 得到 DEK；失败 → `ErrAuth`。
5. 由 DEK 派生 `K_hdr`，校验头 MAC（在信任任何头部偏移/大小之前）；失败 → `ErrAuth`。
6. 读入元数据区（360 起 `12 + MetaLen` 字节），用 `K_meta` 与元数据 AAD 解密；校验 `meta.v` 与 `meta.size == PlainSize`。
7. 返回 `Reader`；`Read`（顺序）与 `ReadAt`（随机）按块按需解密。

## 10. 恢复密钥与恢复记录

### 10.1 恢复密钥编码

- 256-bit 随机数（32 字节），Crockford Base32（字母表 `0123456789ABCDEFGHJKMNPQRSTVWXYZ`，去掉 I、L、O、U 防抄写混淆）编码为 **52 个符号**，按每 4 个一组用 `-` 连接 → 13 组，共 64 个字符（52 符号 + 12 连字符）。
- 解析宽容：忽略大小写、`-`、空格、制表/换行；`O→0`、`I/L→1`；但只接受规范编码（末 4 位填充必须为 0 且回编码一致），否则 `ErrInvalidKey`。

### 10.2 恢复记录文件

加密时默认同步落盘一份 JSON 记录，文件名由输出基名 + FileID 前 4 字节（8 位十六进制）组成：

```
<sanitized base name 去掉 .cbx2 后缀，最多 48 字符>-<fileid前4字节hex>.recovery.json
```

例：输出 `report.pdf.cbx2`，FileID `1a2b3c4d…` → `report.pdf-1a2b3c4d.recovery.json`。

JSON 字段（拒绝未知字段）：

```json
{
  "format": "CBX2-RECOVERY",
  "version": 1,
  "recovery_key": "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
  "file_id": "<32 位小写 hex>",
  "file_name": "<原文件名，可选>",
  "created": "<RFC3339 时间>",
  "note": "This recovery key can decrypt only the CBX2 file with the matching file_id ..."
}
```

- 也接受「纯密钥文件」：整个文件只有一行恢复密钥（`ParseRecord` 自动识别）。
- `recovery.FileID` 用于把记录绑定到唯一容器：CLI 在解锁前比对记录 `file_id` 与容器头中的 FileID，不符直接报「belongs to a different file (file_id mismatch)」。

### 10.3 存放位置与安全边界

- 默认目录：`$CBX_RECOVERY_DIR`，未设置时为 `~/.cbx/recovery`（**不是**密文所在目录，避免随同步盘一起外泄）。
- 目录权限 0700；记录文件写入为原子 + fsync。
- **任何同时拿到恢复记录（或恢复密钥）和密文的人都可以解密该文件**，无需口令；反之仅有密文与记录但无口令/恢复密钥者不能。请把记录与密文分开存放（密码管理器、离线 U 盘等）。
- 口令、恢复记录、打印出的密钥三者全部丢失 → 数据不可恢复。`--recovery=false` 时不生成恢复槽与记录，忘记口令即不可恢复。
- 加密终端上打印的恢复密钥只显示一次。

## 11. 强度档位与参数范围

| 档位 | ArgonTime | ArgonMem (KiB) | ArgonPar |
|---|---:|---:|---:|
| `standard`（默认） | 3 | 65536（64 MiB） | 1 |
| `strong` | 4 | 262144（256 MiB） | 1 |

硬性范围：`ArgonTime 1..10`、`ArgonMem 8192..1048576 KiB`、`ArgonPar 1..4`、`ChunkSize 64 KiB..64 MiB`（默认 1 MiB）、`MetaLen 16..4128`（默认 4096）。超出范围的文件头一律拒绝，避免解析器被恶意参数拖垮（KDF 资源放大）。

## 12. CLI 用法（`cbx`）

CBX2 命令（默认带恢复密钥）：

```text
cbx encrypt2 <file> [options]        加密为 <file>.cbx2（默认生成恢复密钥并落盘）
cbx decrypt2 <file.cbx2> [options]   口令解密；口令错误时自动回退到已持久化的恢复记录
cbx recover  <file.cbx2> [options]   用恢复密钥解密（自动在恢复目录发现记录，或 --recovery-file）
cbx recover-info <record>            打印恢复记录中的恢复密钥
cbx inspect2 <file.cbx2> [options]   显示公共头；带口令时显示加密元数据
cbx verify2  <file.cbx2> [options]   校验全部块（不写输出）
```

常用选项：

```text
-o, --out <path>          输出路径（默认 <file>.cbx2 / 去掉 .cbx2）
    --force               覆盖已存在的输出
    --rm                  成功后删除源文件
    --kdf <standard|strong>
    --chunk-size <64K..64M>   CBX2 默认 1M
    --recovery[=false]        默认 true：创建恢复槽并落盘恢复记录
    --recovery-dir <dir>      恢复记录目录（默认 $CBX_RECOVERY_DIR 或 ~/.cbx/recovery）
    --recovery-file <path>    decrypt2/inspect2/verify2/recover：直接用记录或密钥文件解锁
    --password-stdin / --password-file <p>
    --json / --quiet
```

行为要点：
- 口令不以命令行参数传递；交互终端无回显输入。
- `encrypt2` 的 `--json` 输出包含 `recovery`、`recovery_persisted`、`recovery_file`、`recovery_key` 等字段；非 JSON 模式在终端上打印一次恢复密钥。
- `decrypt2`/`verify2`/`inspect2` 带口令凭据时，若口令失败且默认恢复目录存在匹配 `file_id` 的记录，会自动用恢复记录解锁（`unlocked_with` 为 `recovery-auto:<path>`）。
- `recover` 不要求口令；`--recovery-file` 指向缺失/非法文件会明确报错；同一目录下找不到匹配记录时报 `no recovery record`。
- 退出码：0 成功；1 I/O 或内部错误；2 用法错误；3 口令错/恢复钥错/文件损坏/记录与文件不匹配；4 输出已存在或取消。

## 13. 错误与安全语义

- `vault.ErrAuth`：口令错、恢复密钥错、密文/元数据/头部被篡改、文件被截断或加长、槽类型缺失，统一返回，不泄露具体原因。
- `format.ErrFormat`：结构非法（魔数、版本、保留位、参数越界等）。
- `recovery.ErrInvalidKey`：恢复密钥格式错误。
- 恢复记录删除（`recovery.DeleteRecord`）前会先按合法记录解析，拒绝删除任意文件。

## 14. 测试覆盖（`internal/cbx2/*/**_test.go` 与 `internal/cli/cbx2_cli_test.go`）

- `format`：头部编解码往返、字段偏移、22 种非法头拒绝、档位查找、布局（空文件/满块/跨多块/超大）、槽查找与命名。
- `vault`：0/1/100/64K±1/2×64K/2×64K+7 字节往返、未知大小重写头、错误口令与错误恢复钥、篡改矩阵（MAC/槽/元数据 nonce/密文/截断/扩展/各块各位置）、FileID/Salt 随机性、失败加密清理恢复记录、不可写恢复目录中止加密、首次读取明文前恢复记录已落盘、随机访问 Writer 写/扩展/跨块/Truncate/重开验证、无恢复密钥加密。
- `recovery`：生成/格式化/解析（大小写、无连字符、空格、O/I/L 混淆）、非法密钥拒绝、记录保存/加载/拒绝覆盖、文件名推导、裸密钥、非法 JSON、删除保护、默认目录解析、Unicode 文件名。
- `cli`：encrypt2/verify2/inspect2/decrypt2 JSON 流程、恢复记录不在密文目录、显式/自动/回退恢复、记录与文件不匹配拒绝、冲突与 `--force`、`--recovery=false`、不可写恢复目录中止、缺失记录报错、help/version 文本。
