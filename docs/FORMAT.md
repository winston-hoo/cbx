# CBX1 文件格式规范 v1

本规范定义一个单文件、可分块认证加密的容器格式（扩展名 `.cbx`）。
所有整数均为**小端序（little-endian）**。所有随机数据来自操作系统 CSPRNG。

```
magic "CBX1" | header 60B | meta (nonce + ciphertext) | chunk_0 | chunk_1 | ... | chunk_n (final)
```

## 1. 固定头部（60 字节）

| 偏移 | 长度 | 字段 | 说明 |
|---|---|---|---|
| 0 | 4 | `magic` | ASCII `CBX1` |
| 4 | 1 | `version` | `0x01` |
| 5 | 1 | `flags` | 保留，必须为 `0x00`，非 0 拒绝 |
| 6 | 1 | `kdf_id` | `0x01` = Argon2id |
| 7 | 1 | `aead_id` | `0x01` = XChaCha20-Poly1305 |
| 8 | 16 | `salt` | 随机盐 |
| 24 | 4 | `argon_time` | Argon2 迭代次数 t |
| 28 | 4 | `argon_mem` | Argon2 内存上限 m，单位 KiB |
| 32 | 1 | `argon_parallelism` | Argon2 并行度 p |
| 33 | 3 | `reserved` | 必须全为 `0` |
| 36 | 4 | `chunk_size` | 明文分块大小，字节 |
| 40 | 16 | `nonce_prefix` | 随机前缀 |
| 56 | 4 | `meta_len` | 元数据密文字节数（含 16 字节 tag） |

### 参数合法范围（解密/解析时必须校验）

| 字段 | 范围 |
|---|---|
| `version` | 必须为 1 |
| `flags` | 必须为 0 |
| `kdf_id` / `aead_id` | 必须为 1 |
| `argon_time` | 1 – 10 |
| `argon_mem` | 8192 – 1048576 KiB（8 MiB – 1 GiB） |
| `argon_parallelism` | 1 – 4 |
| `reserved` | 全 0 |
| `chunk_size` | 65536 – 67108864 字节（64 KiB – 64 MiB） |
| `meta_len` | 16 – 65536 字节 |

## 2. 密钥派生

```
master   = Argon2id(password_utf8, salt, t=argon_time, m=argon_mem KiB, p=argon_parallelism, keyLen=32)
enc_key  = HKDF-SHA256(ikm=master, salt=salt, info="CBX1 enc",  L=32)
meta_key = HKDF-SHA256(ikm=master, salt=salt, info="CBX1 meta", L=32)
```

- 口令按 UTF-8 原始字节处理，不做规范化。
- 派生后 `master` 必须清零（尽力）。

## 3. 元数据区

紧接固定头部，由 `meta_nonce`（24 字节随机）与 `meta_ciphertext`（`meta_len` 字节）组成。

- 明文为 JSON（UTF-8）：`{"v":1,"name":"report.pdf","size":123456,"mtime":1700000000}`
  - `v` 格式版本；`name` 原始文件名；`size` 明文字节数；`mtime` Unix 秒，可省略。
- 加密：`XChaCha20-Poly1305(key=meta_key, nonce=meta_nonce, plaintext=JSON, AAD=header(60B))`
- `meta_len` = JSON 长度 + 16（tag）。
- 解密后必须校验：`meta_len - 16 <= 4096`；JSON 可解析且 `v == 1`。（`name` 仅作提示，输出路径绝不直接使用。）

## 4. 数据区

- 明文按 `chunk_size` 切块，第 `i` 块（从 0 开始）。
- **nonce**：`nonce_prefix (16B) || uint64_le(i)`，共 24 字节。
- **AAD** = `SHA256(header || meta_nonce || meta_ciphertext) || uint64_le(i) || uint8(is_final)`，共 41 字节。
- **密文** = `XChaCha20-Poly1305(key=enc_key, nonce, plaintext_chunk, AAD)` = 明文块 + 16 字节 tag。
- 最后一块 `is_final=1`，其余为 0。
- 空文件写入一个空明文的 final 块（16 字节 tag）。
- 数据区最小长度 16 字节；每个非 final 块的明文长度必须等于 `chunk_size`，最终块明文长度在 `0..chunk_size`。

### 流式读取判断

读取方每次尝试读 `chunk_size + 16` 字节：
- 读到恰好 `chunk_size + 16` 且后面无更多数据 → final 块，明文长度 `chunk_size`；
- 读到 `chunk_size + 16` 且后面还有数据 → 非 final 块；
- 读到少于 `chunk_size + 16` 字节 → 最后一块，明文长度 = 读数 - 16（至少 16），`is_final=1`。
- 没有任何数据 → 截断，认证失败。

## 5. 强度档位

| 档位 | argon_mem | t | p |
|---|---|---|---|
| standard（默认） | 65536 KiB | 3 | 1 |
| strong | 262144 KiB | 4 | 1 |

写入时使用用户选择的档位；读取时完全以文件头参数为准。

## 6. 错误与安全语义

- 认证失败（口令错误、文件被篡改、截断、追加、块重排）统一视为 `ErrAuth`，不区分具体原因。
- 输出文件必须先写同目录临时文件，全部校验通过后再原子改名；任何失败删除临时文件。
- 解析头部时必须完成上述范围校验，拒绝畸形文件。
