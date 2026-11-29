# 第三方参考与许可声明

本项目为原创实现，但开发过程中参考了以下第三方资源。本文件说明参考内容、方式与对应许可。

## 1. huawei-lpv2（参考实现与 wiki）— MIT 许可

- 仓库：<https://github.com/zyv/huawei-lpv2>（作者 zyv，MIT License，见仓库 LICENSE）
- wiki：<https://github.com/zyv/huawei-lpv2/wiki>（Wire-protocol / Communication-Protocol /
  Service:-DeviceConfig / Service:-Notification / Service:-Fitness / Service:-LocaleConfig）

**参考方式**：阅读其协议 wiki 与 Python 源码以理解 LPv2 帧格式、TLV 编码、认证与加密流程；
本项目按 wiki 描述独立实现（并补全了其未实现的分片/重组），未复制其代码文件（未 vendored）。

**使用的 MIT 测试数据（黄金向量）**：来自其 `huawei/test_protocol.py` 的协议测试向量，
这些向量是对协议行为的描述性事实，已在对应测试的注释与 PROTOCOL_NOTES.md 中标注出处：

- VarInt 向量：`0→00, 1→01, 127→7F, 128→81 00, 8193→C0 01, 16383→FF 7F, 16384→81 80 00`
- 帧向量：`Packet(1/2, TLV(3,"abc")) → 5A 00 08 00 01 02 03 03 61 62 63 E1 D3`
- 认证摘要向量：`compute_digest(v1材料, "", "") = BD376640...03B0`
- MAC 派生密钥向量：v1 + `FF:FF:FF:FF:FF:CC` → `EEFF25872ABB191A15378524AFC089E6`

MIT 许可文本要求保留版权声明；因以上仅为少量测试向量且均已标注来源，未随库分发其代码。
如需完整许可文本见 <https://github.com/zyv/huawei-lpv2/blob/master/LICENSE>。

## 2. Gadgetbridge — AGPL-3.0 许可

- 仓库：<https://codeberg.org/Freeyourgadget/Gadgetbridge>
  （AGPL-3.0，部分文件头部标注 AGPLv3；华为部分主要贡献者 Damien Gaignon、Martin.JM 等）
- 相关文件（阅读过的协议事实来源）：
  - `app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/HuaweiConstants.java`
    （GATT 服务/特征 UUID）
  - `.../devices/huawei/HuaweiCrypto.java`（认证摘要、密钥派生、AES 细节）
  - `.../devices/huawei/HuaweiPacket.java`（帧解析、分片参数、片索引起始值）
  - `.../devices/huawei/packets/DeviceConfig.java`（1/1..1/8、1/14、1/15、1/19 的 tag 与结构）
  - `.../devices/huawei/HuaweiTLV.java`（加密 TLV 结构与包内 IV 解密方式）
  - `.../service/devices/huawei/requests/GetAuthRequest.java`（nonce 拼接顺序、
    challenge/response 取 64B 摘要前 32B）
  - `.../service/devices/huawei/HuaweiSupportProvider.java`（连接初始化顺序、密钥管理方式）

**GPL 纪律声明**：本项目遵守「只阅读理解协议后自行实现」的原则——Gadgetbridge 的 Java 代码
**未被复制、翻译或逐行移植**；其 Java 文件未随本项目分发。我们仅提取了**协议事实**
（UUID、命令 ID、TLV tag 编号、字节布局、摘要算法步骤），这些是不受版权保护的技术事实。
所有关键事实在代码注释与 docs/PROTOCOL_NOTES.md 中标注了具体出处 URL。

## 3. 其他参考

- psolyca 的协议笔记 gist（huawei-lpv2 wiki 首页引用）：
  <https://gist.github.com/psolyca/68fdfee0960737c1234f8d7f7a6c143a>（未直接使用，仅列为后续调研线索）
- 经典 CRC 校验向量 `crc16_xmodem(b"123456789") == 0x31C3`：CRC-16/XMODEM 公开目录值
  （如 reveng / CRC catalog），属公开测试事实。

## 4. 依赖

| 依赖 | 许可 | 用途 |
| --- | --- | --- |
| bleak | MIT | BLE 传输（BlueZ） |
| cryptography | Apache-2.0 / BSD-3 | AES、HMAC-SHA256 |
| pytest（dev） | MIT | 测试 |
| ruff（dev） | MIT | Lint |

## 5. 商标与免责

「Huawei」「Watch GT」为华为公司商标，本项目与华为无隶属或背书关系。本项目为社区逆向工程
成果的实现，仅供学习研究使用；使用本项目产生的任何后果由使用者自行承担。
