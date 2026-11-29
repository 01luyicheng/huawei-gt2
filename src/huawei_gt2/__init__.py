"""huawei_gt2：华为 Watch GT 2 的 Linux 原生 Python 客户端（LPv2 私有协议）。

模块导览：
- tlv.py         TLV/VarInt 编解码
- frames.py      线路帧、CRC16-XMODEM、分片与重组、Packet
- crypto.py      认证摘要、AES-CBC/GCM、密钥派生、IV
- transport.py   bleak 传输与 MockTransport
- client.py      异步客户端（请求/响应关联、排队、握手）
- services/      服务层命令定义（DeviceConfig 等）
- mock_device.py 内置模拟手表（测试与 --mock 演示）
- cli.py         hwgt2 命令行
"""

__version__ = "0.1.0"
