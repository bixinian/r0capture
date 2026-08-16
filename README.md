# r0capture HAR Edition

面向 Android 应用的 Frida 加密流量采集工具，当前仓库以 `r0capture_har.py` + `script_har.js` 为主，支持将解密后的应用层数据同时保存为 PCAP 和 HAR 1.2。

## 上游项目与许可证

本项目是基于以下开源项目的个人二次开发版本，不代表上游项目的官方发行版：

- **上游项目**：[r0ysue/r0capture](https://github.com/r0ysue/r0capture)
- **更早的实现基础**：[BigFaceCat2017/frida_ssl_logger](https://github.com/BigFaceCat2017/frida_ssl_logger)
- **底层参考实现**：[google/ssl_logger](https://github.com/google/ssl_logger)

本仓库保留原始许可证和版权声明，详见 [`LICENSE`](LICENSE)。新增代码、修复和行为差异均属于本仓库维护范围；上游项目的问题请优先在对应上游仓库查询。

## 本项目特征

相较于传统的 SSL 日志脚本，本版本重点增强了采集完整性、HAR/PCAP 重组和 Android 新版本兼容性：

- **Frida Spawn / Attach 两种模式**：支持 USB 设备和远程 `frida-server`，Spawn 模式先注入 Hook 再恢复进程，减少启动阶段漏包。
- **Native SSL + Java 网络层联合采集**：默认覆盖 `SSL_read`、`SSL_write`、Java Socket/Keystore 以及 SSL 会话和端点元数据。
- **多进程采集**：默认跟踪同一应用的普通子进程，可用 `--main-only` 或 `--no-multi-process` 缩小范围。
- **WebView/Chromium 进程规避**：对 Android 16/Trichrome 常见的 `sandboxed_process`、renderer 进程进行识别，避免无效的 ptrace 注入导致宿主应用崩溃。
- **Native 热路径缓冲**：使用 Frida `CModule` ring buffer 批量转发 SSL 明文，降低在网络线程中直接调用 JavaScript 的阻塞风险。
- **PCAP 输出**：将捕获的明文 TCP 流重组为可供 Wireshark 分析的 PCAP 文件。
- **HAR 1.2 输出**：支持 HTTP/1.x 和 HTTP/2 的请求、响应、头部、正文、连接信息及进程来源标记；HTTP/2 解码依赖 `hpack`。
- **重定向保真**：对无响应体的 3xx 记录原始 wire response，并将后续最终响应归并到同一逻辑请求，避免状态码和正文不一致。
- **本地时间保留**：HAR 的 `startedDateTime` 使用采集主机的本地时区和 ISO-8601 偏移。
- **诊断开关**：提供 `--no-java-hooks`、`--no-native-metadata`、`--no-multi-process`、`--main-only` 等选项，用于定位特定 ROM、进程或 Hook 问题。
- **可选详细日志**：`-v` 模式输出调用栈和十六进制数据；普通模式保留低噪声进度信息。

## 环境要求

- Android 设备或模拟器上的 Frida 注入环境；
- 电脑端 `frida` 与设备端 `frida-server` 使用相同核心版本；
- Python 3.9+（推荐 Python 3.11）；
- Windows 用户可按需安装 `win_inet_pton`；
- HTTP/2 HAR 解码建议安装 `hpack`。

安装 Python 依赖：

```bash
python -m pip install frida frida-tools loguru hpack
```

`-v` 模式使用仓库内的 [`myhexdump.py`](myhexdump.py)，不需要额外安装 hexdump 包。

## 快速开始

### USB Spawn 模式

```bash
python r0capture_har.py -U -f \
  -p capture.pcap \
  -har capture.har \
  com.example.app
```

### USB Attach 模式

```bash
python r0capture_har.py -U \
  -p capture.pcap \
  -har capture.har \
  com.example.app
```

### 远程 frida-server

```bash
python r0capture_har.py -H 192.168.1.10:886 \
  -p capture.pcap \
  -har capture.har \
  com.example.app
```

### 详细输出

```bash
python r0capture_har.py -U -f -v \
  -p capture.pcap \
  -har capture.har \
  com.example.app
```

## 命令行参数

| 参数 | 说明 |
| --- | --- |
| `-U`, `--isUsb` | 连接 USB 设备 |
| `-f`, `--isSpawn` | Spawn 应用并在恢复前加载 Hook |
| `-H HOST:PORT` | 连接远程 `frida-server` |
| `-p PATH`, `-pcap PATH` | 写入 PCAP 文件 |
| `--har PATH` | 写入 HAR 1.2 文件 |
| `-v`, `-verbose` | 输出详细日志、调用栈和 hexdump |
| `--main-only` | 仅 Hook 主进程 |
| `--no-multi-process` | 禁用普通子进程采集 |
| `--no-java-hooks` | 禁用 Java Socket/Keystore 采集 |
| `--no-native-metadata` | 禁用 SSL 端点和会话元数据查询 |
| `-ssl LIB` | 指定需要 Hook 的 SSL 库匹配模式 |
| `-w SECONDS` | 等待指定秒数后开始处理 |
| `PROCESS` | 应用包名、Frida 应用名或进程 PID |

完整参数可使用：

```bash
python r0capture_har.py --help
```

## 输出说明

- `capture.pcap`：明文 TCP 流，适合使用 Wireshark 检查连接和协议内容；
- `capture.har`：HAR 1.2，适合在浏览器开发者工具、HAR 分析器或自动化测试工具中查看；
- 日志文件：由 `loguru` 按进程名和时间戳生成，运行目录应自行规划，避免将抓包数据提交到公共仓库。

HAR 条目包含 `_r0capture.processId` 和 `_r0capture.processName` 字段，用于区分多进程来源。抓包数据可能包含账号、令牌和业务正文，请在上传仓库前确认已清理本地输出文件。

## 文件结构

```text
r0capture_har.py   # Python 采集、流重组、PCAP/HAR 输出
script_har.js      # Frida Hook、Native ring buffer、Java 网络层采集
myhexdump.py       # -v 模式使用的本地 hexdump 实现
pic/               # README 配图
LICENSE            # 上游许可证和版权声明
```

## 已知边界

- 独立 WebView/Chromium renderer 中、且未经过宿主 Cronet/Conscrypt 的流量，可能无法通过 ptrace Hook 获取；
- HTTP/3、QUIC、自定义 native 网络栈以及完全独立的进程需要单独适配；
- Frida 客户端和设备端 `frida-server` 版本不一致时，Spawn、Child-gating 或 Java API 解析可能失败；
- 设备 ROM 的 ptrace、SELinux、Frida 兼容性问题可能影响注入结果。

## 致谢

感谢上游作者及相关项目维护者：

- [r0ysue/r0capture](https://github.com/r0ysue/r0capture)
- [BigFaceCat2017/frida_ssl_logger](https://github.com/BigFaceCat2017/frida_ssl_logger)
- [google/ssl_logger](https://github.com/google/ssl_logger)
- [爱吃菠菜的总结文章](https://bbs.pediy.com/user-760871.htm)

本仓库的修改内容仅代表当前维护者，不改变上游项目的归属和许可证要求。
