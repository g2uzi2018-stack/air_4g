# `air_4g` — 合宙 Air780E 4G 模块全功能 AI 网关

面向 AI Agent（MCP / Function Calling / HTTP API / CLI）设计的合宙 **Air780E**（`AirM2M_780E_V1183_LTE_AT`）全功能宿主驱动与服务网关。

## 为什么必须本地建库，而不能只靠 SIM 卡存短信/通话记录？

经本机硬件实测确认：
1. **容量极小且满槽即拒收**：模块内部存储（`ME`）仅 **10 个槽位**，SIM 卡（`SM`）仅 **60 个槽位**，每条中文长短信的每个分片（67 字/片）都会独立占用 1 个槽位；一旦占满，运营商将拒绝投递后续一切验证码与新短信。
2. **出厂默认不落卡、落卡不拼装**：模块出厂默认 `AT+CNMI=1,2,0,0,0` 直接向串口吐裸 PDU，若无后台守护进程监听会直接丢信；且 SIM 卡不重组多段长短信、不记录已发送短信、不支持全文检索与事件唤醒。
3. **语音/SIM 电话簿硬件边界**：**Air780E**（移芯 EC618 标准版，固件 `V1183`）硬件与固件**不支持 VoLTE 及 2G/3G 语音通话**，也不支持 SIM 电话簿/通话记录（`AT+CPBS` / `AT+CLIP` / `AT+SETVOLTE` 均返回 `ERROR`）。

**本网关采用的方案**：
- **单守护进程独占串口 + 多客户端并发共享**：`air4g serve` 自动识别 `VID_19D1&PID_0001&MI_02`（备选 `MI_06`，硬编码屏蔽持续吐二进制日志的 `MI_04`），配置 `AT+CMGF=0`（全程 3GPP PDU 模式）+ `AT+CPMS="SM","SM","SM"` + `AT+CNMI=2,1,0,0,0`。
- **SIM 断电缓冲 + Persist-Before-Delete 事务收割**：主机离线期间新短信暂存于 SIM 卡 60 槽位缓冲；守护进程在线或重启时自动扫描 `ME` + `SM`，**先在本地 SQLite（WAL + `synchronous=FULL`）单事务内完成原始分片持久化与长短信 UDH 重组，提交成功后再执行 `AT+CMGD` 清空 SIM 槽位**，既永不爆卡又零丢信。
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
| **事件审计与诊断** | SQLite `modem_events` 全生命周期审计、SSE `Last-Event-ID` 断点续传、只读白名单 AT 诊断 | `/api/events/stream`, `POST /api/at` |

---

## 快速使用

### 1. 安装与启动守护进程

```powershell
pip install -e .
air4g serve
```

- Web 实时监控与调试台：`http://127.0.0.1:8780/`
- OpenAPI 交互文档：`http://127.0.0.1:8780/docs`
- Streamable HTTP MCP 端点：`POST http://127.0.0.1:8780/mcp`

> **免手动启动**：直接运行 `air4g mcp` 或任意 `air4g ...` CLI 命令时，若检测到 `127.0.0.1:8780` 尚未运行，客户端会自动在后台拉起唯一守护进程，多个 AI Agent 可同时无冲突共享同一 4G 模块。

### 2. 给 AI 挂载 MCP Server（Claude Desktop / Codex / Cursor / Antigravity）

**Stdio 模式配置**：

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
