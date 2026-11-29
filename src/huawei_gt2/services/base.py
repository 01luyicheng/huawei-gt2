"""服务层命令基类：为后续新增服务（weather / fitness 等）提供统一骨架。

每个命令用一个 CommandSpec 子类描述：

- service_id / command_id：协议中的 SS / CC；
- Tags：该命令的 TLV tag 常量；
- build_request()：构造请求 Packet；
- parse_response()：把响应 Packet 解析为 Python 数据（dataclass / 基本类型）。

协议事实来源（各命令 docstring 标注具体 URL）：
- huawei-lpv2 wiki 各 Service 页
- https://github.com/zyv/huawei-lpv2/blob/master/huawei/services/device_config.py
- Gadgetbridge packets/DeviceConfig.java（AGPL-3.0，仅参考协议结构）
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, ClassVar

from ..frames import Packet
from ..tlv import TLV, Command


@dataclass
class RequestSpec:
    """构造请求所需的附加参数占位（当前多数命令无需参数）。"""


class CommandSpec:
    """命令描述基类。子类按需覆写 build_request / parse_response。"""

    service_id: ClassVar[int]
    command_id: ClassVar[int]
    # 请求是否需要加密（依设备而定，握手后的业务命令通常加密）
    encrypted: ClassVar[bool] = False

    class Tags:
        """子类中定义该命令的 TLV tag 常量。"""

    @classmethod
    def build_request(cls, **kwargs: Any) -> Packet:
        raise NotImplementedError(f"{cls.__name__} 未实现 build_request")

    @classmethod
    def parse_response(cls, packet: Packet) -> Any:
        raise NotImplementedError(f"{cls.__name__} 未实现 parse_response")

    @classmethod
    def _empty_packet(cls, *tags: int) -> Packet:
        """构造「仅含若干空值 TLV」的请求包（很多查询命令的请求就是空 TLV 列表）。"""
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(tag) for tag in tags]),
        )
