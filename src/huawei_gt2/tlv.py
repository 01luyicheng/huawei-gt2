"""TLV（Tag-Length-Value）编解码。

协议格式（ASN.1 X.690 DER 风格，详见 docs/PROTOCOL_NOTES.md）：

    TAG(1B)  LENGTH(VarInt)  VALUE

- TAG 最高位（0x80）为 1 时，VALUE 中嵌套一个或多个 TLV；
- LENGTH 采用 VarInt（大端 7 比特分组，最高位为继续位）；
- 整数一律大端（network byte order）。

协议出处：
- https://github.com/zyv/huawei-lpv2/wiki/Wire-protocol
- 参考实现（MIT）：https://github.com/zyv/huawei-lpv2/blob/master/huawei/protocol.py
"""

from __future__ import annotations

from collections.abc import Iterator


class TLVError(ValueError):
    """TLV 编解码错误（长度不合法、缓冲区截断等）。"""


def encode_int(value: int, length: int = 2) -> bytes:
    """将非负整数按大端编码为定长字节串。"""
    if value < 0:
        raise TLVError(f"整数必须非负: {value}")
    return value.to_bytes(length=length, byteorder="big")


def decode_int(data: bytes, signed: bool = False) -> int:
    """将大端字节串解码为整数。"""
    return int.from_bytes(bytes(data), byteorder="big", signed=signed)


def varint_encode(value: int) -> bytes:
    """VarInt 编码：大端 7 比特分组，除最后一组（最低位组）外均置最高位继续位。

    黄金向量（与 huawei-lpv2 测试一致）：
        0 -> 00, 1 -> 01, 127 -> 7F, 128 -> 81 00,
        8193 -> C0 01, 16383 -> FF 7F, 16384 -> 81 80 00
    """
    if value < 0:
        raise TLVError(f"VarInt 必须非负: {value}")
    # 从低位到高位按 7 比特分组
    groups: list[int] = []
    while True:
        groups.append(value & 0x7F)
        value >>= 7
        if value == 0:
            break
    if len(groups) == 1:
        return bytes([groups[0]])
    # 线上顺序为高位在前；除最后一组（最低位组，收尾）外都要置继续位
    wire = [g | 0x80 for g in reversed(groups[1:])]
    wire.append(groups[0])
    return bytes(wire)


def varint_decode(data: bytes | bytearray | memoryview, offset: int = 0) -> tuple[int, int]:
    """从 data[offset:] 解码一个 VarInt，返回 (值, 消耗字节数)。"""
    value = 0
    consumed = 0
    buf = bytes(data)
    while True:
        if offset + consumed >= len(buf):
            raise TLVError("VarInt 编码被截断")
        byte = buf[offset + consumed]
        consumed += 1
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            return value, consumed


class TLV:
    """单个 TLV 字段。

    tag 最高位为 1（即 tag >= 0x80）时，value 为嵌套 TLV 的序列化结果。
    """

    __slots__ = ("tag", "value")

    def __init__(self, tag: int, value: bytes = b"") -> None:
        if not 0 <= tag <= 0xFF:
            raise TLVError(f"tag 超出 1 字节范围: {tag}")
        self.tag = int(tag)
        self.value = bytes(value)

    @property
    def is_nested(self) -> bool:
        """tag 最高位是否置位（嵌套 TLV）。"""
        return bool(self.tag & 0x80)

    def encode(self) -> bytes:
        return bytes([self.tag]) + varint_encode(len(self.value)) + self.value

    @classmethod
    def decode_prefix(cls, data: bytes | bytearray | memoryview, offset: int = 0) -> tuple[TLV, int]:
        """从 data[offset:] 解码一个 TLV，返回 (TLV, 结束偏移)。"""
        buf = bytes(data)
        if offset >= len(buf):
            raise TLVError("TLV 数据为空")
        tag = buf[offset]
        length, consumed = varint_decode(buf, offset + 1)
        end = offset + 1 + consumed + length
        if end > len(buf):
            raise TLVError(f"TLV 值被截断: 需要 {length} 字节，仅剩 {len(buf) - offset - 1 - consumed}")
        return cls(tag=tag, value=buf[offset + 1 + consumed : end]), end

    @classmethod
    def decode_all(cls, data: bytes) -> list[TLV]:
        """解码整段数据为 TLV 列表（必须恰好消耗完）。"""
        tlvs: list[TLV] = []
        offset = 0
        while offset < len(data):
            tlv, offset = cls.decode_prefix(data, offset)
            tlvs.append(tlv)
        return tlvs

    def nested(self) -> list[TLV]:
        """若为嵌套 TLV，则解析其内部 TLV 列表。"""
        if not self.is_nested:
            raise TLVError(f"tag 0x{self.tag:02X} 不是嵌套 TLV")
        return TLV.decode_all(self.value)

    def as_int(self) -> int:
        return decode_int(self.value)

    def as_str(self) -> str:
        return self.value.decode("utf-8")

    def __eq__(self, other: object) -> bool:
        return isinstance(other, TLV) and (self.tag, self.value) == (other.tag, other.value)

    def __hash__(self) -> int:
        return hash((self.tag, self.value))

    def __repr__(self) -> str:
        return f"TLV(tag=0x{self.tag:02X}, value={self.value.hex(' ')!r})"


class Command:
    """TLV 序列容器（对应包体中 SS CC 之后的命令负载）。"""

    __slots__ = ("tlvs",)

    def __init__(self, tlvs: list[TLV] | None = None) -> None:
        self.tlvs: list[TLV] = list(tlvs) if tlvs is not None else []

    def encode(self) -> bytes:
        return b"".join(tlv.encode() for tlv in self.tlvs)

    @classmethod
    def from_bytes(cls, data: bytes) -> Command:
        return cls(tlvs=TLV.decode_all(data))

    def append(self, tlv: TLV) -> Command:
        self.tlvs.append(tlv)
        return self

    def find(self, tag: int) -> TLV | None:
        """按 tag 查找（仅顶层），找不到返回 None。"""
        return next((t for t in self.tlvs if t.tag == tag), None)

    def get(self, tag: int) -> TLV:
        """按 tag 查找（仅顶层），找不到抛 KeyError。"""
        tlv = self.find(tag)
        if tlv is None:
            raise KeyError(f"缺少 tag 0x{tag:02X}")
        return tlv

    def contains(self, tag: int) -> bool:
        return self.find(tag) is not None

    def __contains__(self, tag: int) -> bool:
        return self.contains(tag)

    def __iter__(self) -> Iterator[TLV]:
        return iter(self.tlvs)

    def __len__(self) -> int:
        return len(self.tlvs)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, Command) and self.tlvs == other.tlvs

    def __repr__(self) -> str:
        return f"Command({self.tlvs!r})"
