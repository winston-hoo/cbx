# CBX 加密工具

CBX 是一个用 Go 编写的**认证文件加密工具**，提供命令行（`cbx`）和 Windows 桌面 GUI（`cbx-gui`）两种形态：把任意文件加密成可校验、可随机访问的 `.cbx2` 容器，并支持「密码 + 恢复密钥」双密钥槽。

- 标准库之外的依赖仅 `golang.org/x/crypto`、`golang.org/x/sys`、`golang.org/x/term`、`github.com/TheTitanrain/w32`、`github.com/sqweek/dialog`，以及一个 vendored 的 WebView2 绑定（`third_party/go-webview2`）。
- 不联网、不收集数据；所有加解密都在本机完成。

## 特性

- **认证加密**：CBX2 容器采用 AES-256-GCM，每个文件有随机 256-bit DEK，口令与恢复密钥分别通过 Argon2id + HKDF 包装 DEK（最多 4 个密钥槽）。
- **恢复密钥**：`encrypt2` 默认生成 256-bit 恢复密钥并写入 `*.recovery.json` 记录（默认 `~/.cbx/recovery`，与密文分开存放），忘记口令时可用 `recover` 解锁、或让 `decrypt2` 自动回退。
- **随机访问**：固定步长分块（默认 1 MiB，可 64 KiB–64 MiB），支持 `ReadAt` / `WriteAt` / `Truncate`，为后续文件夹 / 盘符级加密保险箱打底。
- **完整性校验**：`verify2`（或 GUI 的「校验完整性」）逐块验证而无需写出明文；文件被截断、加长、篡改任意字节都会被拒绝。
- **强度档位**：`standard`（Argon2id t=3, 64 MiB, p=1）与 `strong`（t=4, 256 MiB, p=1）。
- **桌面 GUI**：`cbx-gui.exe` 提供 加密 / 解密 / 校验完整性 / 查看信息 四个页面，内嵌单文件 WebView2 界面，原生 Windows 窗口，支持文件选择对话框；WebView2 不可用时自动回退到本地回环桥接 + Edge/Chrome `--app` 模式。
- **旧版格式**：保留 CBX1（XChaCha20-Poly1305 顺序流）的 `encrypt/decrypt/inspect/verify` 命令，仅用于兼容旧文件。

## 目录结构

```text
cbx/
├─ cmd/cbx/                 CLI 入口
├─ cmd/cbx-gui/             GUI 入口（main.go / bridge.go / ops.go / win.go，web/index.html 通过 go:embed 内嵌）
├─ internal/
│  ├─ cbx2/format/          CBX2 头部、密钥槽、常量
│  ├─ cbx2/vault/           加密流、随机访问 Reader/Writer、校验
│  ├─ cbx2/recovery/        恢复密钥编码与恢复记录
│  ├─ cbx1/                 CBX1 旧格式
│  ├─ cli/                  命令实现（cbx2.go / commands.go / prompt.go）
│  ├─ desktop/              GUI 后端操作（ops.go）与 Windows 窗口逻辑（win.go）
│  └─ fileio/               文件读写辅助
├─ docs/                    CBX2-FORMAT.md / FORMAT.md 及设计调研
├─ testdata/                跨实现测试向量（reference.json + gen-reference.mjs）
├─ third_party/go-webview2/ WebView2 绑定（本地 replace）
└─ tools/cryptobench/       AEAD 吞吐基准工具（可选）
```

## 构建

要求 Go 1.27+（`go.mod` 使用 `go 1.27.5`）。

```bash
# 在 cbx/ 目录下
go build -o cbx.exe ./cmd/cbx
go build -o cbx-gui.exe ./cmd/cbx-gui

# 可选：发布版可加 -ldflags "-H=windowsgui -s -w" 隐藏控制台窗口并压缩体积
```

仓库根目录已附带编译好的 `cbx.exe` 与 `cbx-gui.exe`（Windows amd64），不重新编译也可直接使用；若只需源码可删除二者后自行构建。

## CLI 用法

```text
cbx encrypt2 <file> [options]      加密为 <file>.cbx2；恢复密钥先 fsync 落盘，再写数据块
cbx decrypt2 <file.cbx2> [options] 用口令解密；口令错误时自动尝试恢复记录
cbx recover  <file.cbx2> [options] 用恢复密钥解密（自动发现，或 --recovery-file <p>）
cbx recover-info <record>          打印恢复记录中的恢复密钥
cbx inspect2 <file.cbx2> [options] 显示公共头；带口令时显示加密元数据
cbx verify2  <file.cbx2> [options] 校验全部块，不写出明文

# 旧格式（CBX1）
cbx encrypt <file> [options] / decrypt <file.cbx> [options] / inspect <file.cbx> [options] / verify <file.cbx> [options]
```

常用选项：

```text
-o, --out <path>          输出路径（默认 <file>.cbx2 / 去掉 .cbx2）
    --force               覆盖已存在的输出
    --rm                  成功后删除源文件
    --kdf standard|strong 加密强度档位（默认 standard）
    --chunk-size <size>   CBX2 默认 1M（64K..64M）
    --recovery[=false]    CBX2 encrypt2：是否创建恢复槽（默认 true）
    --recovery-dir <dir>  恢复记录目录（默认 $CBX_RECOVERY_DIR 或 ~/.cbx/recovery）
    --recovery-file <p>   decrypt2/inspect2/verify2/recover：指定恢复记录或密钥文件
    --password-stdin      从标准输入读取口令（去掉末尾换行）
    --password-file <p>   从文件首行读取口令
    --json                机器可读输出
    --quiet               静默模式
```

示例：

```powershell
# 加密（交互输入口令，无回显；恢复记录写到 ~/.cbx/recovery）
.\cbx.exe encrypt2 .\secret.pdf

# 解密
.\cbx.exe decrypt2 .\secret.pdf.cbx2 -o .\secret.pdf

# 忘记口令时用恢复记录解密
.\cbx.exe recover .\secret.pdf.cbx2 -o .\secret.pdf --recovery-file "$HOME\.cbx\recovery\secret.pdf-xxxxxxxx.recovery.json"

# 校验完整性 / 查看信息
.\cbx.exe verify2 .\secret.pdf.cbx2 --password-stdin
.\cbx.exe inspect2 .\secret.pdf.cbx2 --password-stdin --json

# 管道输入口令
"your-password" | .\cbx.exe decrypt2 .\secret.pdf.cbx2 -o .\secret.pdf
```

退出码：`0` 成功；`1` I/O 或内部错误；`2` 用法错误；`3` 口令/恢复密钥错误或文件损坏；`4` 输出已存在或用户取消。

## GUI 用法

双击 `cbx-gui.exe` 即可。界面包含四个页面：

- **加密文件**：选择文件、输出位置、输入并确认口令、可选强度档位与恢复记录目录。
- **解密文件**：选择 `.cbx2` / `.cbx`、输入口令、指定输出路径。
- **校验完整性**：不写出明文，验证整个容器是否被篡改、截断或损坏。
- **查看信息**：读取公共头（无需口令）；输入口令可查看受保护的元数据（原始文件名、大小、修改时间）。

说明：

- GUI 的 WebView2 用户数据目录优先放在 `cbx-gui.exe` 同目录的 `cbx-gui-data\webview2` 下（该目录已 gitignore，可删除，运行时会自动重建）。
- 若 WebView2 初始化失败（例如系统缺少 Edge WebView2 Runtime），会自动回退为本地回环地址桥接 + 系统已安装的 Edge/Chrome 以 `--app` 模式打开，功能等价。
- GUI 启动路径若失败会把原因写入 `cbx-gui-error.log`（位于工作目录）。

## 格式文档与安全语义

- [`docs/CBX2-FORMAT.md`](docs/CBX2-FORMAT.md)：CBX2 v2 完整规范（头部布局、密钥槽、密钥派生、AAD/MAC、元数据区、块区、恢复记录、参数范围）。
- [`docs/FORMAT.md`](docs/FORMAT.md)：CBX1 v1 旧格式规范。
- [`docs/research/`](docs/research/)：快速加密方案调研（按文件 / 文件夹 / 盘符）与多粒度设计笔记，属于前瞻设计，尚未实现。

安全要点：

- 口令不接受命令行明文参数（避免出现在进程列表 / shell 历史中）；交互输入关闭回显，使用后清零内存缓冲区。
- 加解密采用「先写临时文件再原子重命名」，`--rm` 仅在成功后删除源文件；恢复记录在任何数据块加密前 `fsync` 落盘，写不出恢复记录则中止加密。
- 恢复记录是明文密钥材料，请与密文分开保存（不要放在同步目录里）；恢复密钥、口令、恢复记录三者全部丢失则数据无法恢复。
- 本项目为个人工具，密码学实现未经过第三方审计，请自行评估风险后再用于重要数据。

## 测试

```bash
go test ./...
```

- `internal/cbx2/*`：格式解析/校验、加解密往返、篡改/截断拒绝、恢复密钥与恢复记录、随机读写。
- `testdata/reference.json`：独立的 Node.js 参考实现（`testdata/ref/gen-reference.mjs`，需 `CBX_NODE_REF` 指向安装了 `libsodium-wrappers-sumo` 的目录）生成的跨实现测试向量。
- `cmd/cbx-gui` 与 `internal/desktop`：桥接协议、文件操作与 GUI 设置/恢复目录等。

## 许可证

[MIT](LICENSE)。`third_party/go-webview2` 保留其原始 LICENSE。
