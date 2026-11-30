# huawei-gt2

华为 **Watch GT 2** 的 Linux 原生 Python 客户端。手表通过经典蓝牙 **RFCOMM** 使用华为私有协议
**LPv2（Huawei Link Protocol v2）** 通信（2026-11-30 调机后确认：GT 2 走 BT_CLASSIC/RFCOMM，
非 BLE GATT；数据链路经 SDP 服务 `82FF3820-8411-400C-B85A-55BDB32CF060`）。
本项目目标是完整实现该协议的传输层与业务命令，全部为 Python（无 Android 依赖）。

> 当前为 **第一阶段（传输与链路层 + 基础命令）**：帧编解码、TLV、RFCOMM 传输、握手/认证、
> DeviceConfig 基础命令与 CLI 已完成，全部功能以离线单元测试验证。
> **手表尚未接入真机**，所有标记 [真机验证] 的行为待实际连接后确认。

## 项目目标

- Linux 上直接与 Watch GT 2 通信：读取电量 / 产品信息、同步时间、（后续）天气、运动数据等
- 不依赖 Gadgetbridge（Android/Java），只依赖 Python `socket(AF_BLUETOOTH)` + `cryptography`
- 协议实现可测试：传输层抽象可替换为 Mock，握手到命令的全流程可离线回归

## 技术栈

| 组件 | 选型 |
| --- | --- |
| 语言 | Python >= 3.10 |
| 传输 | 经典蓝牙 RFCOMM（`socket.AF_BLUETOOTH` + `BTPROTO_RFCOMM`，经 SDP 解析 channel） |
| 加密 | cryptography（AES-128-CBC/GCM、HMAC-SHA256） |
| 测试 | pytest（全部离线，不触碰真实蓝牙） |
| Lint | ruff |

## 安装与使用

```bash
python3 -m venv .venv
.venv/bin/pip install -e .            # 或 .venv/bin/pip install -e '.[dev]'

# 离线演示（不需要手表）：内置模拟手表完整走一遍握手 + 命令
.venv/bin/hwgt2 --mock info
.venv/bin/hwgt2 --mock battery
.venv/bin/hwgt2 --mock time

# 真实连接（待真机验证）—— 使用经典蓝牙 RFCOMM 传输
.venv/bin/hwgt2 --transport rfcomm --address <MAC> --key <32位十六进制> info
```

传输层选择：`--transport rfcomm`（推荐，GT 2 实际链路）或 `--transport bleak`（BLE 对比）。

`--key` 为 16 字节连接密钥：官方华为运动健康 App 由 **17 位华为账号 ID** 派生；
Gadgetbridge 则在首次连接时随机生成并保存。该密钥必须与手表侧绑定时使用的密钥一致，
否则认证/加密命令会失败（详见 `docs/PROTOCOL_NOTES.md`）。

## 架构

```
cli.py                 hwgt2 命令行（scan / info / time / battery，--mock 演示）
  │
client.py              Gt2Client：异步请求/响应关联（按 service/command ID）、
  │                    命令排队（同一时刻一个事务）、超时、握手（认证/绑定）、
  │                    响应解密（包内 IV，tag 124/125/126）、结果码校验
  │
frames.py              线路帧：CRC16-XMODEM、非分片/分片帧编解码、
  │                    FrameParser 流式重组（粘包/半包/分片）、Packet(BODY=SS CC TLVs)
  │
tlv.py                 TLV / VarInt / Command（ASN.1 DER 风格，tag 最高位为嵌套）
crypto.py              认证摘要（双重 HMAC-SHA256）、AES-CBC(PKCS7)/GCM、
  │                    IV 计数器、绑定密钥的 MAC 派生密钥
transport.py           BaseTransport 抽象 + BleakTransport（真实 BLE）+ MockTransport
services/              服务层命令定义
  ├─ base.py           CommandSpec 可扩展基类（weather/fitness/workout 直接子类化）
  ├─ device_config.py  DeviceConfig(service 1)：1/1、1/2、1/3、1/4、1/5、1/7、1/8
  │                       与握手用 1/14、1/15、1/19
  ├─ fitness.py        Fitness(service 7)：7/2 用户信息、7/3 今日汇总、7/21-7/23 状态
  │                       与 7/10-7/13 分块数据（TLV build/parse）
  ├─ weather.py        Weather(service 0x0F=15)：15/1-15/10 能力协商 / 当前天气 / 预报 / 状态
  └─ workout.py        Workout(service 23)：23/7 计数、23/8 汇总、23/10 分块数据（基础
                        位图解析，原始文件明细 TODO）
weather/               天气数据源抽象：base（WeatherProvider）+ open_meteo + qweather +
                        push（能力协商→当前天气→预报编排）；工厂 get_provider(name, **cfg)
storage.py             SQLite 落库：daily_totals / heart_rate / sleep / workouts，upsert 幂等
mock_device.py         MockWatch：内存模拟手表（测试与 --mock 共用）
```

数据路径：`bleak notify → FrameParser（重组/校验 CRC）→ Packet → 按 (service, command)
关联 Future → 调用方`；发送方向相反，超过 `max_frame_size` 自动分片。

## 测试

```bash
.venv/bin/pytest          # 159 个用例，全部离线（不触碰真实蓝牙）
.venv/bin/ruff check .
```

覆盖：CRC/TLV/帧黄金向量（含 huawei-lpv2 MIT 测试向量）、分片重组（含粘包、
半包、错误分支）、握手全流程（含绑定/不绑定两种）、时间同步往返、
加密（CBC/GCM、密钥错误分支）、响应分片重组、请求分片、超时、命令排队、
异步通知、健康数据同步（MockTransport 离线流程 + SQLite 落库）、CLI --mock 冒烟。

## 状态矩阵

### 已实现（离线测试通过）

| 模块 | 内容 |
| --- | --- |
| tlv.py | VarInt/TLV/Command 编解码、嵌套 TLV、整数大端 |
| frames.py | CRC16-XMODEM、非分片帧、分片帧编解码、流式重组（双向） |
| crypto.py | 认证摘要（v1-v4）、AES-128-CBC(PKCS7) / GCM、IV 计数器、绑定密钥派生 |
| transport.py | MockTransport 全功能；BleakTransport 代码就绪（未实测） |
| rfcomm.py | RfcommTransport：经典蓝牙 RFCOMM（SDP 解析 channel + socket 流，未实测） |
| client.py | 请求/响应关联、命令排队、超时、握手、加密命令收发 |
| services/device_config.py | 1/1、1/2、1/3、1/4、1/5、1/7、1/8、1/14、1/15、1/19 |
| services/fitness.py | Fitness(service 7)：7/2 用户信息、7/3 今日汇总、7/21/7/22/7/23 状态、7/10-7/13 分块数据 |
| services/workout.py | Workout(service 23)：23/7 计数、23/8 汇总、23/10 分块数据（原始文件明细 TODO） |
| services/weather.py | 天气(service 0x0F=15)：15/9 启动、15/5 温度单位、15/2 能力协商、15/6 扩展能力、15/10 日出/月相、15/1 当前天气、15/8 预报、15/4 状态确认 |
| services/weather.py | Weather(service 0x0F=15)：15/9 启动、15/5 温度单位、15/2 能力协商、15/6 扩展能力、15/10 日出/月相、15/1 当前天气、15/8 预报、15/4 状态确认 |
| weather/ | 数据源抽象 + open-meteo / qweather 提供商 + `push_weather` 编排（离线 mock 测试） |
| storage.py | SQLite 落库：daily_totals / heart_rate / sleep / workouts，upsert 幂等 |
| cli.py | scan / info / time / battery，--mock 全流程演示（hwgt2 fitness/weather 命令及 client.push_weather 待协同注册） |

### 待真机验证

- RFCOMM 传输层实测：SDP channel 解析、`socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM)` 连接、读/写
- 认证摘要的消息前缀（challenge=0100 / response=0110，huawei-lpv2 两者均用 0110）
- 1/15 绑定状态语义（status==1 视为已绑定而跳过 1/14 是否正确）
- 1/5 时区编码（huawei-lpv2 与 Gadgetbridge 两种编码并存）
- 1/2、1/3 请求/响应的 tag 方向与候选命令表映射
- 1/7 请求 tag 集合与响应 tag 解析范围
- 命令加密算法选择（默认 CBC；GCM 依设备）
- 连接密钥的来源（华为账号 ID 派生流程未实现，目前由用户提供）
- TruSleep 分期语义与血氧/压力明细：结构未在公开资料中固定（待真机/进一步逆向）
- Workout 分块明细：仅实现基础位图解析，原始文件重组（服务 0x0A / 0x2C）标注 TODO

## 下一步

1. **真机接入**：`hwgt2 scan` → 连接 → 记录 `--debug` 日志，逐项确认上表 [真机验证] 行为
2. 17 位华为账号 ID → 密钥的派生流程（参考官方 App 行为/社区笔记，待调研）
3. `services/notification.py`（1/2 通知服务，推送消息到手表）
5. Watch GT 2 特有模式：若 1/1 响应指示非 normal mode，需补充握手分支
6. 断线重连的会话状态恢复（重新握手）与通知订阅持久化

## 文档

- [docs/PROTOCOL_NOTES.md](docs/PROTOCOL_NOTES.md)：已确认的协议细节与出处
- [THIRD_PARTY_NOTES.md](THIRD_PARTY_NOTES.md)：第三方参考与许可声明

## 许可

MIT（见 pyproject.toml；第三方参考见 THIRD_PARTY_NOTES.md）。
