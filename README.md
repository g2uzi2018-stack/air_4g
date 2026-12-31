# `air_4g` — 合宙 Air780E 4G 模块全功能 AI 网关

面向 AI Agent（MCP / Function Calling / HTTP API / CLI）设计的合宙 **Air780E**（`AirM2M_780E_V1183_LTE_AT`）全功能宿主驱动与服务网关。

## 为什么必须本地建库，而不能只靠 SIM 卡存短信/通话记录？

经本机硬件实测确认：
1. **容量有限**。本机模块存储（`ME`）有 **10 个槽位**，SIM 卡（`SM`）有 **60 个槽位**，实际容量以 `AT+CPMS` 返回为准。长短信每片独占一个槽位，存满可能导致新短信无法落卡。网关发出的中文长短信每片最多容纳 67 个 UTF-16 码元，部分表情占两个码元。
2. **出厂默认不落卡、落卡不拼装**：模块出厂默认 `AT+CNMI=1,2,0,0,0` 直接向串口吐裸 PDU，若无后台守护进程监听会直接丢信；且 SIM 卡不重组多段长短信、不记录已发送短信、不支持全文检索与事件唤醒。
3. **语音/SIM 电话簿硬件边界**：**Air780E**（移芯 EC618 标准版，固件 `V1183`）硬件与固件**不支持 VoLTE 及 2G/3G 语音通话**，也不支持 SIM 电话簿/通话记录（`AT+CPBS` / `AT+CLIP` / `AT+SETVOLTE` 均返回 `ERROR`）。

**本网关采用的方案**：
- **单守护进程独占串口 + 多客户端并发共享**：`air4g serve` 自动识别 `VID_19D1&PID_0001&MI_02`（备选 `MI_06`，硬编码屏蔽持续吐二进制日志的 `MI_04`），配置 `AT+CMGF=0`（全程 3GPP PDU 模式）+ `AT+CPMS="SM","SM","SM"` + `AT+CNMI=2,1,0,0,0`。
- **先入库再清槽**。配置生效、模块仍供电且在网时，主机离线期间可由 SIM 卡暂存短信。守护进程初始化成功、收到 `+CMTI` 或周期扫描时会读取 `ME` 和 `SM`。每个分片在同一个 SQLite 事务中保存原始 PDU 并更新重组结果，提交后默认用 `AT+CMGD` 删除对应槽位，含已入库的草稿和已发送记录。读到截断分片会单槽复读，仍截断则保留原槽位。清槽失败见 `air4g sms sync --json` 返回的 `delete_errors`。
- **AI 原生能力**：内置验证码（OTP）提取、零轮询阻塞等待 `wait_for_sms`、缺片超时边界标记（防止缺片首尾数字误拼假验证码）、结构化错误码与幂等发送键 `idempotency_key`。

---

## 已引出的全部硬件功能

| 类别 | 功能 | 底层机制 |
| --- | --- | --- |
| **短信中心 (核心)** | 中英文/Unicode 收发、UDH 长短信自动分片与重组、OTP 验证码提取、`wait_for_sms` 阻塞等待、会话聚合、SIM 自动收割清槽 | `AT+CMGF=0`, `AT+CPMS`, `AT+CNMI=2,1`, `AT+CMGL=4`, `AT+CMGS`, `AT+CMGD` + 纯 Python 3GPP TS 23.040 引擎 |
| **硬件与射频遥测** | IMEI/IMSI/ICCID/SMSC、运营商识别、CSQ/CESQ/RSRP/RSRQ、服务小区 (EARFCN/PCI/CellID/TAC)、芯片温度 (°C) 与供电电压 (V) | `AT+CGSN`, `AT+CIMI`, `AT+ICCID`, `AT+CSQ`, `AT+CESQ`, `AT+ECBCINFO`, `AT+ECADC=all`, `AT+ECBAND?` |
| **基站定位 (LBS)** | 零 API Key 实时基站经纬度定位 | `AT+SAPBR` + `AT+CIPGSMLOC=1,1` |
| **4G 蜂窝网络工具** | 强制走 4G SIM 卡出口的 HTTP/HTTPS 请求、4G DNS 解析、4G ICMP Ping、NTP 授时 | `AT+HTTPINIT/HTTPSSL/HTTPACTION/HTTPREAD`, `AT+CSTT/CIICR/CIFSR`, `AT+CDNSGIP`, `AT+CIPPING`, `AT+CNTP` |
| **RNDIS 网卡管理** | 查询宿主 Windows RNDIS 网卡 IPv4/IPv6/网关、**自动检测默认路由抢占风险**、动态开关 RNDIS | `MI_00` WMI/NetAdapter 探测 + `AT+RNDISCALL=1/0` |
| **4G MQTT 客户端** | 片上受控 MQTT 会话（连接、订阅、发布、二进制安全 `+MSUB` 下行消息入库） | `AT+MCONFIG`, `AT+MIPSTART`, `AT+MCONNECT`, `AT+MSUB`, `AT+MPUB` |
| **片上 Flash 沙箱** | 模组内置 ~228KB Flash 读写删（严格限制于根目录 `ai_*` 前缀，硬隔离保护 `.nvm` 射频校准文件） | `AT+FSMEM`, `AT+FSLS`, `AT+FSCREATE`, `AT+FSWRITE`, `AT+FSFLSIZE`, `AT+FSREAD`, `AT+FSDEL` |
| **事件与诊断** | SQLite `modem_events` 业务事件、SSE 断点续传、只读白名单 AT 诊断、`NET_STATUS` 网络状态指示灯开关（`AT+CNETLIGHT=0/1`，不影响硬件直连电源灯） | `/api/events/stream`, `POST /api/at`, `GET /api/at/audit`, `GET/POST /api/hardware/net-light` |

---

## 快速使用

### 1. 安装与启动守护进程

在项目根目录使用 Python 3.11 及以上版本，依赖由 `pyproject.toml` 声明。前台运行时按 Ctrl+C 停止并释放串口。

```powershell
python -m pip install -e .
air4g serve
```

默认监听所有 IPv4 接口（`0.0.0.0:8780`）。局域网访问时，将 `<设备IP>` 替换为运行守护进程的设备在局域网中的 IPv4 地址。若在 Windows 上运行，需在防火墙放行入站 TCP 8780。

| 入口 | 本机 | 局域网 |
| --- | --- | --- |
| Web 控制台 | `http://127.0.0.1:8780/` | `http://<设备IP>:8780/` |
| OpenAPI 交互文档 | `http://127.0.0.1:8780/docs` | `http://<设备IP>:8780/docs` |
| Streamable HTTP MCP | `POST http://127.0.0.1:8780/mcp` | `POST http://<设备IP>:8780/mcp` |

**未设密码且监听 `0.0.0.0` 时，能访问该端口的局域网客户端可直接读取和发送短信。在本机或局域网内的其他设备上，浏览器打开的任意网页也可能代为读取和发送短信。**

建议设置 `AIR4G_API_TOKEN` 作为网页登录密码（同时用于 CLI/MCP 客户端），可阻止恶意网页借浏览器跨站调用需要认证的接口。**密码只用 ASCII 字符，含中文会导致网页无法登录。**

自动启动的守护进程使用发起请求的 CLI/MCP 客户端自己的 `AIR4G_API_TOKEN`。如果只在某个终端临时设置密码，其他未设置密码的客户端可能启动无密码服务。建议将该变量设为用户级或系统级环境变量。Windows 可用以下命令为当前用户设置，先将占位符替换为自己的密码。

```powershell
setx AIR4G_API_TOKEN "<你的密码>"
```

执行 `setx` 后，重新打开 PowerShell 并重启 MCP 客户端以读取新值。在新终端中运行 `air4g serve` 启动服务。

启用后，在控制台登录框输入密码并按回车。页头的“退出登录”会清除当前标签页保存的密码和 SSE 使用的 Cookie。未设置密码时直接进入控制台。

仅需本机访问时，设置 `AIR4G_HOST=127.0.0.1` 后重启，或运行 `air4g serve --host 127.0.0.1`。Host 和 Origin 检查仅在绑定回环地址时生效。

运行 `air4g mcp` 或发起 CLI 业务请求时，客户端默认连接 `http://127.0.0.1:8780`。若回环地址上的服务不可用，客户端默认尝试后台启动守护进程。`AIR4G_HOST`（默认 `0.0.0.0`）与连接目标相同或为同地址族的通配地址时，守护进程按该配置监听，否则监听连接目标地址。目标为 `localhost` 时，默认仍监听 `0.0.0.0`。关闭客户端不会停止后台服务。用 `air4g --no-auto-start status --json` 可仅连接已有服务。非回环地址不会自动启动。守护进程持有独占锁，模块未就绪时会在后台重连，`/api/health` 的 `ok` 表示服务可用，模块状态看 `modem_connected`。

启动前通过环境变量配置，已运行的守护进程需要重启才会读取新值。

| 环境变量 | 用途及默认值 |
| --- | --- |
| `AIR4G_DATA_DIR` | 源码或可编辑安装默认用仓库 `data/`，普通安装默认用用户目录下的 `.air4g/`。其中 `air4g.db` 保存短信、MQTT 消息和事件，自动启动日志为 `daemon.log` |
| `AIR4G_PORT`、`AIR4G_BAUDRATE` | 默认自动选择 AT 串口，波特率为 115200。指定串口时仍须是枚举到的 Air780E `MI_02` 或 `MI_06`，也可用 `air4g serve --serial-port` 指定 |
| `AIR4G_HARDWARE_LOCK` | 硬件独占锁路径，默认使用系统临时目录下的 `air4g-hw-19d1-0001.lock`。同一模块的守护进程应共用此路径，与数据目录无关 |
| `AIR4G_HOST`、`AIR4G_HTTP_PORT` | 默认监听 `0.0.0.0:8780`，`air4g serve --host ... --port ...` 可覆盖环境变量 |
| `AIR4G_BASE_URL` | 指定客户端连接地址，`air4g --base-url ...` 优先于该变量。自动启动时沿用连接地址中指定的端口 |
| `AIR4G_API_TOKEN` | 默认未设置。启用后用作网页登录密码，客户端通过 Bearer 头认证，SSE 使用 `SameSite=Strict` Cookie |
| `AIR4G_KEEP_SMS_ON_SIM` | 默认关闭，设为 `1`、`true` 或 `yes` 后仍入库，但不自动删除 `SM` 和 `ME` 的记录 |
| `AIR4G_NET_LIGHT` | 启动/重连时的 `NET_STATUS` 网络指示灯策略：`off`（默认，下发 `AT+CNETLIGHT=0`）、`on`（开启）、`keep`（保持当前状态仅查询）。硬件直连电源灯（PWR）不受软件控制 |
| `AIR4G_HARVEST_INTERVAL`、`AIR4G_MULTIPART_TIMEOUT`、`AIR4G_MULTIPART_WINDOW` | 周期扫描间隔、缺片转为可见的等待时间、允许补片的时间窗口，单位秒，分别默认 45、45、600。后台约每 5 秒或收到通知时检查 |

SSE 首次连接默认只收新事件，`/api/events/stream?since_id=0` 从头回放。重连时取 `Last-Event-ID` 和 `since_id` 中较大的值，返回该 ID 之后的事件。可见的截断或缺片收件使用 `sms.partial`，完整收件使用 `sms.received`。分片归属冲突时不会给出已验证的验证码。

### 2. 给 AI 挂载 MCP Server（Claude Desktop / Codex / Cursor / Antigravity）

下例使用已安装项目依赖的 Python 解释器。将 `/path/to/air_4g/src` 替换为实际源码路径，已安装 `air4g` 时可省略 `env`。MCP 的 `flash_fs` 写文件需传 `content`，`mqtt_action` 发布需传 `message`。要写入或发布空内容，请显式传空字符串。

```json
{
  "mcpServers": {
    "air4g": {
      "command": "python",
      "args": ["-m", "air4g.cli", "mcp"],
      "env": {
        "PYTHONPATH": "/path/to/air_4g/src"
      }
    }
  }
}
```

### 3. CLI 常用命令（支持 `--json` 供终端 AI 直接调用）

```powershell
# 查看模块全量状态（信号、小区、温压、SIM、RNDIS 路由检测、短信统计）
air4g status --json

# 查看功能支持矩阵（含硬件不支持项说明）
air4g capabilities --json

# 发送中英文或长短信
air4g sms send 10086 "CXLL" --json

# 阻塞等待新验证码短信（零轮询实时唤醒）
air4g sms wait --keyword "验证码" --timeout 60 --json

# 查看短信列表 / 会话列表
air4g sms list --limit 20 --json
air4g sms conversations --json

# 4G 基站定位
air4g locate --json

# 强制走 4G 流量执行 DNS / Ping / HTTPS 请求
air4g net dns www.baidu.com --json
air4g net ping 223.5.5.5 --count 3 --json
air4g net http https://www.baidu.com/robots.txt --json
```

`sms list --search` 和 `sms wait --keyword` 按字面子串匹配，`%` 和 `_` 也按原文查找。`sms read --all` 只标记已经可见的未读收件。默认等待从调用后新变为可见的短信开始，含刚刚拼完的长短信。指定 `--since-id` 时只匹配 ID 更大的消息。

发送时可用 `--idempotency-key` 给同一次发送指定非空键。收到 `OUTCOME_UNKNOWN` 时先查 `sms list` 或 `sms get`，也可用相同号码、正文和键查询已有发送结果。仅当已有记录为 `failed` 且没有已发送、提交中或结果未知的分片时，同键再次请求才会重发。删除本地发送记录也会删除该键。

## 离线验证

在仓库根目录、已安装 `pyproject.toml` 的项目依赖和 `dev` 测试依赖的环境下运行 `python -m pytest -q`。测试使用临时 SQLite 库、模拟串口和进程内 HTTP 请求，无需接入模块。
