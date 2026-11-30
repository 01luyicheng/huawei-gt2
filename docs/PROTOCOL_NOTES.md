# LPv2 协议笔记（已确认细节摘要）

本文记录本项目实现所依据的协议事实与出处。**协议常量/结构属于事实，可自由使用**；
标注 **[待验证]** 的内容尚未在真机上确认。主要出处：

- A = huawei-lpv2 wiki：<https://github.com/zyv/huawei-lpv2/wiki>（Wire-protocol / Communication-Protocol / Service:-DeviceConfig）
- B = huawei-lpv2 代码（MIT）：<https://github.com/zyv/huawei-lpv2/blob/master/huawei/protocol.py> 及 `huawei/services/device_config.py`
- C = Gadgetbridge（AGPL-3.0，仅阅读理解协议事实，未逐行翻译）：
  - `devices/huawei/HuaweiConstants.java`、`devices/huawei/HuaweiCrypto.java`、
    `devices/huawei/HuaweiPacket.java`、`devices/huawei/packets/DeviceConfig.java`
  - `service/devices/huawei/requests/GetAuthRequest.java`、`service/devices/huawei/HuaweiTLV.java`
  - 根目录：<https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge>
- D = 本项目离线验证（MockWatch 与单元测试）

## 1. GATT 服务与特征

| 用途 | UUID | 出处 |
| --- | --- | --- |
| 华为私有服务 | `0000fe86-0000-1000-8000-00805f9b34fb` | C（HuaweiConstants.UUID_SERVICE_HUAWEI_SERVICE，BASE_UUID + `FE86`） |
| 写特征（手机→手表） | `0000fe01-0000-1000-8000-00805f9b34fb` | C（UUID_CHARACTERISTIC_HUAWEI_WRITE）与 B（`GATT_WRITE`）一致 |
| 读特征（手表→手机，Notify） | `0000fe02-0000-1000-8000-00805f9b34fb` | C（UUID_CHARACTERISTIC_HUAWEI_READ）与 B（`GATT_READ`）一致 |
| Honor 备用服务 | `c5f0ad48-cc27-48fd-9f67-8dc8e8f4a9cb` | C（UUID_SERVICE_HONOR_SERVICE，较新 Honor 设备） |
| Honor 写特征 | `2a5fc8bd-3de4-43cb-9449-354bcdeccc70` | C |
| Honor 读特征 | `a563d757-b216-48bc-8a0f-e8dde1f916aa` | C |

连接流程（C）：连接 → 订阅读特征 Notify → 向写特征 Write 发帧。
本项目实现了「已知 UUID 优先 + 全服务扫描 0xFE01/0xFE02 回退」的特征发现。**[待验证]**
写入方式（write with/without response）未确认，默认 without response。**[待验证]**

## 2. 线路帧（出处：A Wire-protocol；分片细节 C HuaweiPacket.serializeSliced）

```
非分片:  5A | LLLL(2B BE) | 00 | BODY | CRC16(2B BE)
分片:    5A | LLLL(2B BE) | XX | YY | PAYLOAD | CRC16(2B BE)
```

- `LLLL`：非分片 = `len(BODY) + 1`；分片 = `len(PAYLOAD) + 2`（即标志+索引之外的负载长度）
- `XX`：分片标志，`01` 首 / `02` 中 / `03` 尾；`00` 为非分片
- `YY`：片索引，从 `0x00` 起每片递增（模 256，C 实现）
- 仅首分片的 PAYLOAD 以 `service_id(1B) + command_id(1B)` 开头；各分片负载顺序拼接即为完整 BODY
- CRC16 为 CRC-CCITT/XMODEM（多项式 0x1021、初值 0），计算范围包含 5A 起至负载结束的全部字节
  （等价于 `binascii.crc_hqx(data[:-2], 0)`）
- 默认单帧上限：Gadgetbridge slicesize 默认 `0xF4 = 244` 字节
- 「Multi (partial) package」：A 提到的另一种低层分块，本项目暂未遇到/未实现 **[待验证]**

黄金向量（D，另 huawei-lpv2 MIT 测试亦含同款）：
`Packet(1/2, TLV(3,"abc"))` → `5A 00 08 00 01 02 03 03 61 62 63 E1 D3`

## 3. TLV（出处：A Wire-protocol；实现细节 B protocol.py）

- `TAG(1B) LENGTH(VarInt) VALUE`；TAG 最高位（0x80）置位表示 VALUE 为嵌套 TLV 序列
- LENGTH 为 VarInt：7 比特分组、高位组在前、除最后一组外每组最高位置 1
  - 黄金向量：`0→00, 1→01, 127→7F, 128→81 00, 8193→C0 01, 16383→FF 7F, 16384→81 80 00`
- 整数一律大端（network byte order）
- BODY = `service_id(1B) + command_id(1B) + TLV*`

## 4. 通用 TLV tag 与结果码（出处：A Communication-Protocol）

| Tag | 含义 |
| --- | --- |
| 124 | 加密标志，已知值 `0x01` |
| 125 | AES IV |
| 126 | 密文 |
| 127 | 结果码（4B 大端） |

结果码：100000 OK；100001 失败；100002 不支持；100003 无权限；100004 系统忙；
100005 格式错误；100006 参数错误；100007 内存不足；100008 响应超时；100009 错误。

加密包结构（收发一致，B/C HuaweiTLV.encryptRaw/decryptRaw）：
`TLV(124)=01 + TLV(125)=IV(16B) + TLV(126)=AES(原 TLV 序列)`。
**解密使用的 IV 取自响应包内的 tag 125**（设备自定计数器）。SS/CC 两字节始终明文。

## 5. 握手（normal mode，出处：A Communication-Protocol；细节 B band_lpv2.py + C GetAuthRequest）

顺序：`1/1 链路参数 → 1/19 认证 → 1/15 绑定参数 → 1/14 绑定（可选）→ 加密命令`。

### 1/1 链路参数

- 请求：空值 TLV，tag 1..4（protocol version / max frame size / max link size / connection interval）
- 响应：tag1 协议版本（=2）、tag2 max_frame_size、tag3 max_link_size、tag4 连接间隔(ms)、
  tag5 = `auth_version(2B) + server_nonce(16B)`、tag6 path extend（BTVersion==0 相关，未解析）

### 1/19 认证（挑战-响应）

- digest 算法（C HuaweiCrypto.computeDigest；与 B 的 32B 结果一致——C 的 64B 结果取前 32B 发送，
  见 C GetAuthRequest.java L79-81/L106）：
  - `step1 = HMAC-SHA256(key=固定摘要密钥 || message, msg=nonce)`，`digest = HMAC-SHA256(key=step1, msg=nonce)`
  - `nonce = server_nonce(16B) || client_nonce(16B)`（C GetAuthRequest L54-56）
  - 固定摘要密钥（协议常量）：v1 `70FB6C24035FDB552F38898AEEDE3F69`、
    v2 `93ACDEF76ACB09857DBFE5261AABCD78`、v3 `9C2763A9CCE134766DE3FF6118200553`；
    v4（Honor 设备）复用 v1 材料
  - message：挑战 = `01 00`，应答 = `01 10`（C 约定）。**注意**：huawei-lpv2 两处均用 `01 10`，
    差异点 **[待验证]**
  - 黄金向量（B 测试，MIT）：`compute_digest(v1材料, "", "") = BD376640CD6273FBAEA3251BF34F513DE3B5F34A95DC9B6FDDB93AD596703B0`
- 请求：tag1 = 挑战摘要(32B)，tag2 = `auth_version(2B) + client_nonce(16B)`
- 响应：tag1 = 设备应答摘要(32B)，应与本地 digest_response 一致
- 客户端 nonce 每连接随机生成（16B）
- **连接密钥（16B）不参与 normal mode 的认证摘要**，它用于 1/14 绑定密钥加密与后续命令加密。
  官方 App 的密钥材料为 17 位华为账号 ID（本项目未实现派生，由用户直接提供密钥）**[待验证]**；
  Gadgetbridge 首次连接随机生成 16B 密钥并持久化（C HuaweiSupportProvider L845-867）

### 1/15 绑定参数

- 请求：tag1 空值(status)、tag3 = client_serial（ASCII，本项目取本机 MAC 去冒号后 6 位，模拟
  android.os.Build.SERIAL）、tag4 = `02`（BTVersion）、tag5 空值(max_frame_size)、
  tag7 = 本机 MAC（ASCII）、tag9 空值(加密计数器)
- 响应：tag1 绑定状态、tag2 status_info、tag4 bt_version、tag5 max_frame_size、tag9 加密计数器
- `status == 1` 视为已绑定（跳过 1/14）——依据 B 源码 TODO 注释「not needed if status is already
  correct」，具体语义 **[待验证]**

### 1/14 绑定

- 请求：tag1 空值、tag3 = `00`（请求码）、tag5 = client_serial、tag6 = 绑定密钥、tag7 = IV
- 绑定密钥 = `AES-CBC(key=连接密钥, iv)`，其中加密密钥由设备 MAC 派生（C HuaweiCrypto.createSecretKey）：
  - `mixed[i] = ((k1[i]<<4) ^ k2[i]) & 0xFF`（k1/k2 为版本相关的固定 16B 常量）
  - `h = SHA256(mixed)`；`final[i] = ((h[i]>>6) ^ mac_key[i]) & 0xFF`，`mac_key = (MAC去冒号+"0000")` 的 ASCII
  - 密钥 = `SHA256(final)[:16]`
  - 黄金向量（B 测试）：v1 + `FF:FF:FF:FF:FF:CC` → `EEFF25872ABB191A15378524AFC089E6`
- 响应：tag2 = 绑定状态（0x01 成功）

## 6. 加密（出处：A；B protocol.py；C HuaweiCrypto）

- 算法依设备：AES-128-CBC（PKCS7）或 AES-128-GCM（无填充，128 位标签附密文尾部）
- IV 生成：`12B 随机 + 4B 大端计数器`；计数器每包递增，到 `0xFFFFFFFF` 回绕为 1（B/C 一致）
- 本项目默认 CBC；GCM 需显式开启 **[待验证]**

## 7. DeviceConfig（service 1）命令表

出处：A Service:-DeviceConfig、B huawei/services/device_config.py、C packets/DeviceConfig.java。

| Cmd | 名称 | 请求 | 响应 |
| --- | --- | --- | --- |
| 1/1 | 链路参数 | 空值 TLV 1..4 | 见上文 §5 |
| 1/2 | 支持的服务 | tag1 = 客户端声明支持的服务列表（字节串） | tag2 = 设备支持的服务列表；设备也可能主动推 tag1 **[待验证]** |
| 1/3 | 支持的命令 | tag 0x81 嵌套，内部 (tag2=服务ID, tag3=命令ID列表) 对 | tag 0x81 嵌套，内部 (tag2=服务ID, tag4=0/1 标志列表)；标志需按候选命令表映射回命令 ID **[待验证]** |
| 1/4 | 日期格式 | tag 0x81 嵌套：tag2 日期格式(1B: 1 年在前/2 月在前/3 日在前)、tag3 时间制式(1B: 1=12h/2=24h) | 结果码 |
| 1/5 | 设置时间 | tag1 = Unix 时间戳(4B)、tag2 = 时区（小时 1B + 分钟 1B） | 可回显 tag1 = 设备时间戳 |
| 1/7 | 产品信息 | 空值 TLV 列表（tag 集合依设备：B 用 0..13，C 非 AW 用 {1,2,7,9,10,17,...}，本项目取并集） | tag2 产品类型(int)、tag3 硬件版本(str)、tag7 固件版本(str)、tag9 序列号(str)、tag10 型号(str)、tag17(0x11) 设备名(str)、tag20(0x14) 区域(int) 等 |
| 1/8 | 电量 | tag1 空值 | tag1 = 电量百分比(1B)；可选 tag2 多通道、tag3 状态（C） |
| 1/14 | 绑定 | 见上文 §5 | tag2 状态 |
| 1/15 | 绑定参数 | 见上文 §5 | 见上文 §5 |
| 1/19 | 认证 | 见上文 §5 | 见上文 §5 |

### 1/5 时区编码的两种说法 **[待验证]**

- huawei-lpv2（B set_time）：负时区小时按 `abs(hours)+128` 编码、分钟取正（例如 -5:30 → 向下取整
  小时 -6 → 134, 30）
- Gadgetbridge（C devices/huawei/HuaweiUtil.java getTimeAndZoneId）：小时负数同样 +128 偏置，
  但分钟为带符号字节（-5:30 → 133, 0xE2）
- 本项目采用 huawei-lpv2 编码（向下取整 + 非负分钟），两种编码在整点时区一致

## 9. 健康数据同步服务（service 7：FitnessData）

本节记录已实现的健康数据命令（详见 `src/huawei_gt2/services/fitness.py`）。

出处：
- huawei-lpv2 wiki：https://github.com/zyv/huawei-lpv2/wiki/Service:-Fitness
- huawei-lpv2 huawei/services/fitness.py（MIT）：https://github.com/zyv/huawei-lpv2/blob/master/huawei/services/fitness.py
- Gadgetbridge devices/huawei/packets/FitnessData.java（AGPL-3.0，仅阅读理解协议事实）：
  https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/packets/FitnessData.java

服务 ID：7（十进制）。BR/EDR 模式下（GT 2 实际链路）命令以明文发送（链路层由蓝牙配对加密）；BLE 路径上按 CommandSpec.encrypted 标记加密，由客户端按需处理。

### 9.1 7/2 SetUserInfo（用户健康信息）

请求 TLV：
- tag1 身高(cm, 1B)、tag2 体重(kg, 1B)、tag3 年龄(1B)、tag4 生日（year 2B + month 1B + day 1B）、tag5 性别（1 男 / 2 女 / 3 未知）、tag6 腰围中值(cm)、tag7 腰围最大值(cm)、tag8 VO2 max、tag9 VO2 校准时间、tag11 精度体重(kg*100)

### 9.2 7/3 GetTodayTotals（今日活动汇总）

请求：tag1 空值。响应嵌套 tag 0x81（129）：
- tag2 总卡路里（GB 注释：实际单位为千卡）、tag5 步数、tag7 距离（单位待确认）、
- tag9 最近心率（4B 时间戳秒级 + 1B bpm）、tag10 身高、
- tag 0x83（131）起为各运动类型分块：tag4 运动类型（1 行走/2 跑步/3 攀爬/4 骑行/6 浅睡/7 深睡）、tag5 步数、tag6 卡路里、tag7 距离、tag8 时长(分钟)、tag10 身高

### 9.3 7/21 GetUserInfo（用户信息查询）

wiki 标注 GetUserInfo⁺（权限受限），响应结构未固定。本项目按 7/2 相同 tag 语义做宽松解析，未识别 tag 原样保留。[待验证]

### 9.4 7/22 TruSleepState、7/23 HRMonitorState

tag1：0 关闭 / 1 开启；响应可能回显 tag1。TruSleep 分期的睡眠阶段类型取值未在公开资料中固定。[待验证]

### 9.5 7/10 步数计数、7/11 步数数据；7/12 睡眠计数、7/13 睡眠数据

- 7/10/7/12 请求：嵌套 tag0x81 → tag3=start / tag4=end（4B 秒级）；响应：嵌套 tag0x81 → tag2=count。
- 7/11 步数数据响应：嵌套 tag0x81 → tag2=number、tag3=基准时间戳(4B)、tag0x84 分块列表；每块 tag5=时间偏移(分钟)、tag6=位图数据。位图解析：首字节 bitmap1（最高位置位则再读 1 字节 bitmap2），位值即 tag：bitmap1 0x02=步数、0x04=卡路里、0x08=距离、0x40=心率(单字节)；bitmap2 0x01=血氧、0x02=静息心率。未识别位原样保留。
- 7/13 睡眠数据响应：嵌套 tag0x81 → tag2=number、tag0x83 分段列表；每段 tag4=阶段类型、tag5=时间信息（4B 起始时间戳 + 2B 持续分钟，单位分钟 → 乘 60 得秒）。

## 10. 运动记录服务（service 0x17=23：Workout）

出处：Gadgetbridge devices/huawei/packets/Workout.java（AGPL-3.0，仅阅读理解协议事实）。

- 23/7 WorkoutCount：请求嵌套 tag0x81 → tag3/4(start/end)；响应 tag2=count、tag0x85 条目（tag6=number、tag7=dataCount、tag8=paceCount、tag9=segmentsCount、tag0x0c=spO2Count、tag0x0d=sectionsCount、tag0x0e=trajectoriesData、tag0x0f=divingData）。
- 23/8 WorkoutTotals：请求 tag0x81 → tag2=number；响应 tag0x81（tag4 startTime、tag5 endTime、tag6 calories、tag7 distance、tag8 stepCount、tag9 totalTime、tag0x0c 2B min/max 心率峰值、tag0x14 type 等；错误时 tag0x7f）。
- 23/10 WorkoutData：请求 tag0x81 → tag2=number、tag3=dataNumber；响应 tag0x81 → tag4=rawHeader(14B) + tag5=rawData。头部：workoutNumber(2) + dataNumber(2) + timestamp(4) + interval(1) + dataCount(2) + dataLength(1) + bitmap(2)。位图 bit0..9：心率(1B)、速度(2B)、步频(1B)、swolf(2B)、每步频率(2B)、海拔(4B)、内部数据、卡路里(2B)、频率(2B)、功率(2B)。内部数据（bit6）细字段未解析（详见 Workout.java innerBitmapLengths）。

### 文件传输服务 0x0A / 0x2C

Gadgetbridge 包含 FileDownloadService0A（service id 0x0A，命令 0x01..0x07：调试文件/睡眠文件/GPS 文件/RRI 文件下载等）与 FileDownloadService2C（service id 0x2C，命令 0x01..0x07：配置/数据/分块请求等）。体积大且需分块重组，本项目不实现，仅文档化为已知限制。

## 11. 已知未解决/存疑清单（补充）

10. TruSleep 分期：睡眠阶段类型（tag4）的枚举语义未在公开资料中固定，本项目原样保留整数。
11. Workout 分块明细：原始运动文件（GPS/心率/RRI 等）通过文件传输服务 0x0A / 0x2C 分块下发，本项目不实现重组；23/10 仅解析基础位图字段。
12. 7/3 今日汇总：总步数在部分实现中通过 0x83 分块求和，顶层 tag 语义（tag5/7）与 huawei-lpv2/Gadgetbridge 不一致，以 0x83 分块求和为准，并保留顶层 tag2（总卡路里）。
13. 设备/固件差异：tag 方向、加密开关、结果码语义均需真机逐条确认。

1. challenge/response 的 message 前缀（0100 vs 0110，见 §5）
2. 1/15 绑定状态语义与 1/14 是否可跳过（见 §5）
3. 1/5 时区分钟编码（见 §7）
4. 1/2、1/3 的方向约定（设备是否主动推送）与 1/3 标志位映射表
5. 1/7 请求 tag 集合（设备是否忽略不认识的 tag）
6. Multi (partial) package 的触发场景
7. 帧错误后的重同步策略（当前实现：丢弃缓冲区重建解析器）
8. 连接密钥与华为账号 ID 的派生关系（本阶段由 `--key` 用户提供）
9. GT 2 固件对 1/1 响应中 non-normal-mode 指示的处理（wiki 提到存在其他握手模式，未文档化）

## 12. 天气推送服务（service 0x0F=15）

实现：`src/huawei_gt2/services/weather.py`（命令与 TLV 结构）、`src/huawei_gt2/weather/`（数据源抽象与推送编排）。

协议事实来源（Gadgetbridge，AGPL-3.0，仅阅读理解协议事实，未逐行翻译；文件路径基于 codeberg.org 主分支）：

- Weather.java：https://codeberg.org/Freeyourgadget/Gadgetbridge/raw/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/packets/Weather.java
- SendWeather*.java：https://codeberg.org/Freeyourgadget/Gadgetbridge/raw/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/service/devices/huawei/requests/
- HuaweiWeatherManager.java：https://codeberg.org/Freeyourgadget/Gadgetbridge/raw/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/service/devices/huawei/HuaweiWeatherManager.java

服务 ID：15（0x0F）。命令表（十六进制 / 十进制）：

| Cmd | 名称 | 加密 | 说明 |
| --- | --- | --- | --- |
| 0x09 / 9 | WeatherStart | 是 | 启动天气推送链，请求 tag1=0x03，响应 tag 0x7F 为成功码（0x000186A0=100000 / 0x000186A3 视为成功） |
| 0x05 / 5 | WeatherUnit | 是 | 设置温度单位，tag1=0(摄氏)/1(华氏) |
| 0x02 / 2 | WeatherSupport | 是 | 基础能力位，请求 tag1 空值，响应 tag1 位图（bit0 天气/1 风/2 PM2.5/3 温度/4 地点名/5 当前温度/6 单位/7 AQI） |
| 0x06 / 6 | WeatherExtendedSupport | 是 | 扩展能力位，请求 tag1 空值，响应 tag1 位图（bit0 时间/1 数据源/2 天气图标） |
| 0x0A / 10 | WeatherSunMoonSupport | 是 | 日出/月相能力位，请求 tag1 空值，响应 tag1 位图（bit0 日出日落/1 月相） |
| 0x01 / 1 | CurrentWeather | 是 | 当前天气；嵌套 0x81（0x02 图标/0x03 风向+蒲福风级）、0x85（0x06 低温/0x07 高温），顶层 0x04 PM2.5/0x08 地点名/0x09 当前温度/0x0A 单位/0x0B AQI/0x0C 观测时间/0x0E 数据源/0x0F UV/0x10 湿度/0x11 风速/0x12 体感 |
| 0x08 / 8 | WeatherForecastData | 是 | 逐小时/每日预报；顶层 0x81（逐小时，条目 0x82：0x03 时间/0x04 图标/0x05 温度/0x06 降水概率/0x07 UV）和 0x90（每日，条目 0x91：0x12 时间/0x13 图标/0x14 高温/0x15 低温/0x16 日出/0x17 日落/0x1A 月升/0x1B 月落/0x1E 月相），报文较大时自动分片 |
| 0x04 / 4 | WeatherDevice | 否 | 设备状态确认，tag1=状态值（Gadgetbridge RESULT_SUCCESS_INT=100000） |
| 0x07 / 7 | WeatherErrorSimple | 是 | 简单错误上报，tag1=错误码 |
| 0x0C / 12 | WeatherErrorExtended | 是 | 扩展错误上报，嵌套 0x81（0x02 错误码，0x03 服务端错误标志） |

推送顺序（对齐 HuaweiWeatherManager.sendWeather）：
`WeatherStart → WeatherUnit → WeatherSupport → WeatherExtendedSupport → WeatherSunMoonSupport → CurrentWeather → WeatherForecast → WeatherDevice`。
BR/EDR 模式（GT 2 实际链路）下命令明文发送（链路层由蓝牙配对加密）；`skip_encryption` 会覆盖加密标志。

### 天气数据源（`src/huawei_gt2/weather/`）

- `base.py`：`WeatherProvider` 抽象，`get_weather(lat, lon) -> WeatherSpec`。
- `open_meteo.py`：Open-Meteo（免费、无 Key），https://open-meteo.com/，当前 + 逐小时 + 7 天，WMO 代码映射为 WeatherIcon。
- `qweather.py`：和风天气（需 API Key，参数 `key` 或环境变量 `QWEATHER_KEY`），now / 24h / 7d / air，QWeather 图标代码映射。
- `__init__.py`：工厂 `get_provider(name, **cfg)`，支持 `"open-meteo"` / `"qweather"` 切换。
- `_http.py`：标准库 `urllib` HTTP JSON 客户端，测试通过 monkeypatch 模拟，不触碰网络。

天气推送编排：`weather/push.py` 提供 `push_weather(client, spec)`，依赖 `client.request(packet, encrypted)`（Packet → Packet），供后续注入 `client.push_weather(weather_spec)`；推荐签名：

```python
async def push_weather(self, weather_spec: WeatherSpec) -> None:
```

CLI 子命令建议（待与 cli.py 协同注册）：`hwgt2 weather --lat ... --lon ... --provider open-meteo|qweather [--qweather-key ...] [--mock]`。

[真机验证]：天气命令的响应 tag 方向、成功码语义（0x000186A3 是否应被 client 层视为 OK）、1/1 后非 normal 模式分支、各固件对 15/* 命令的支持情况，均需真机确认。
