"""LPv2 线路帧编解码：CRC16-XMODEM、单包/分片包、流式重组。

帧格式（出处：https://github.com/zyv/huawei-lpv2/wiki/Wire-protocol；
分片细节参考 Gadgetbridge HuaweiPacket.serializeSliced：
https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/HuaweiPacket.java）：

    非分片单包:  0x5A  LLLL  0x00  BODY  CRC16      LLLL = len(BODY) + 1
    分片包:      0x5A  LLLL  XX    YY    PAYLOAD CRC16
                 LLLL = len(PAYLOAD) + 2（XX 标志 1B + YY 片索引 1B）
                 XX: 0x01 首 / 0x02 中 / 0x03 尾；YY 从 0x00 起递增（模 256）
                 仅首分片的 PAYLOAD 含 service_id + command_id

CRC16 为 CRC-CCITT/XMODEM（多项式 0x1021，初值 0），计算范围包含
Magic + 长度 + 标志 + 负载（即除 CRC 本身外的全部字节）。

huawei-lpv2 原实现只支持非分片单包，本模块补全了分片（发送侧拆分 +
接收侧流式重组）。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .tlv import Command

MAGIC = 0x5A

# 分片标志
FLAG_SINGLE = 0x00
FLAG_FIRST = 0x01
FLAG_MIDDLE = 0x02
FLAG_LAST = 0x03

# 帧结构尺寸
HEADER_SIZE = 4  # magic(1) + 长度(2) + 标志(1)
SLICED_HEADER_SIZE = 5  # 额外 1 字节片索引
CRC_SIZE = 2

FRAME_OVERHEAD = HEADER_SIZE + CRC_SIZE  # 非分片帧总开销
SLICED_FRAME_OVERHEAD = SLICED_HEADER_SIZE + CRC_SIZE  # 分片帧总开销

# 默认单帧上限（Gadgetbridge HuaweiPacket.java 的 slicesize 默认值 0xF4）
DEFAULT_MAX_FRAME_SIZE = 0xF4


class FrameError(ValueError):
    """帧解析错误基类。"""


class FrameFormatError(FrameError):
    """帧格式错误（magic、长度、标志非法等）。"""


class FrameCRCError(FrameError):
    """CRC 校验失败。"""


class FrameOrderError(FrameError):
    """分片顺序/索引不连续。"""


def crc16_xmodem(data: bytes, crc: int = 0) -> int:
    """CRC16-CCITT（XMODEM，多项式 0x1021，初值 0），逐位实现。

    与标准库 binascii.crc_hqx(data, 0) 等价（tests/test_frames.py 中有对照）。
    经典测试向量: crc16_xmodem(b'123456789') == 0x31C3。
    """
    crc &= 0xFFFF
    for byte in data:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def encode_frame(body: bytes) -> bytes:
    """编码非分片单包：0x5A + len(body)+1 + 0x00 + body + CRC16。"""
    if not body:
        raise FrameFormatError("BODY 不能为空（至少包含 service_id + command_id）")
    if len(body) + 1 > 0xFFFF:
        raise FrameFormatError("BODY 过长，必须使用分片")
    length_field = len(body) + 1
    head = bytes([MAGIC]) + length_field.to_bytes(2, "big") + bytes([FLAG_SINGLE]) + body
    return head + crc16_xmodem(head).to_bytes(2, "big")


def encode_sliced_frame(flag: int, index: int, payload: bytes) -> bytes:
    """编码一个分片帧：0x5A + len(payload)+2 + flag + index + payload + CRC16。

    payload：首分片 = service_id + command_id + 数据片；后续分片 = 纯数据片。
    """
    if flag not in (FLAG_FIRST, FLAG_MIDDLE, FLAG_LAST):
        raise FrameFormatError(f"非法分片标志: {flag:#x}")
    length_field = len(payload) + 2
    if length_field > 0xFFFF:
        raise FrameFormatError("分片负载过长")
    head = (
        bytes([MAGIC])
        + length_field.to_bytes(2, "big")
        + bytes([flag, index & 0xFF])
        + payload
    )
    return head + crc16_xmodem(head).to_bytes(2, "big")


def fragment_payload(body: bytes, max_frame_size: int) -> list[bytes]:
    """把完整 BODY（含 SS CC）拆分为一组分片帧。

    max_frame_size 为单帧（含 Magic/长度/标志/索引/CRC 的完整帧）允许的最大
    字节数，与 Gadgetbridge 的 slicesize 概念一致（默认 0xF4 = 244）。
    片索引从 0x00 起递增（模 256），与 Gadgetbridge 实现一致。
    """
    if max_frame_size < SLICED_FRAME_OVERHEAD + 1:
        raise FrameFormatError(f"max_frame_size 过小: {max_frame_size}")
    # 每个分片可携带的数据字节数（帧总开销 = magic + 长度 + 标志 + 索引 + CRC）
    chunk_size = max_frame_size - SLICED_FRAME_OVERHEAD
    if len(body) + FRAME_OVERHEAD <= max_frame_size:
        return [encode_frame(body)]

    frames: list[bytes] = []
    offset = 0
    index = 0
    total = len(body)
    while offset < total:
        # 每个分片可携带的数据字节数相同（首分片的 SS CC 已包含在 body 开头）
        take = min(chunk_size, total - offset)
        payload = body[offset : offset + take]
        offset += take
        if offset >= total:
            flag = FLAG_LAST
        else:
            flag = FLAG_FIRST if index == 0 else FLAG_MIDDLE
        frames.append(encode_sliced_frame(flag, index, payload))
        index = (index + 1) & 0xFF
    return frames


@dataclass
class _SlicedState:
    """正在重组中的分片包状态。"""

    chunks: bytearray
    last_flag: int
    next_index: int


class FrameParser:
    """流式帧解析器：feed() 喂入任意长度的字节流，内部重组并回调完整包体。

    - 处理粘包/半包（notify 数据按 ATT 包到达，与帧边界无关）；
    - 自动识别非分片帧与分片帧，分片包跨多帧重组后一次性回调；
    - BODY = service_id(1B) + command_id(1B) + TLV 负载。
    """

    def __init__(self, on_body: Callable[[bytes], None]) -> None:
        self._buffer = bytearray()
        self._on_body = on_body
        self._sliced: _SlicedState | None = None

    def feed(self, data: bytes) -> None:
        """喂入收到的原始字节（可能包含 0 个或多个帧）。"""
        self._buffer.extend(data)
        self._parse_buffer()

    def _parse_buffer(self) -> None:
        while True:
            frame = self._try_extract_frame()
            if frame is None:
                return
            flag, index, payload = frame
            if flag == FLAG_SINGLE:
                # 单包与进行中的分片包互不影响（异步通知可能插在分片之间）
                self._on_body(bytes(payload))
            else:
                self._handle_slice(flag, index, payload)

    def _try_extract_frame(self) -> tuple[int, int, bytes] | None:
        buf = self._buffer
        if len(buf) < HEADER_SIZE:
            return None
        if buf[0] != MAGIC:
            raise FrameFormatError(f"magic 字节错误: {buf[0]:#04x}（期望 0x5A），丢弃 1 字节后可重试")
        length_field = int.from_bytes(buf[1:3], "big")
        # 长度字段 = 标志字节之后的字节数 + 1（wiki 约定，用于校验）
        if length_field < 1:
            raise FrameFormatError(f"长度字段非法: {length_field}")
        frame_len = HEADER_SIZE + (length_field - 1) + CRC_SIZE
        if len(buf) < frame_len:
            return None
        frame = bytes(buf[:frame_len])
        del buf[:frame_len]

        expected_crc = crc16_xmodem(frame[:-CRC_SIZE])
        actual_crc = int.from_bytes(frame[-CRC_SIZE:], "big")
        if expected_crc != actual_crc:
            raise FrameCRCError(f"CRC 校验失败: 期望 {expected_crc:#06x}, 实际 {actual_crc:#06x}")

        flag = frame[3]
        if flag == FLAG_SINGLE:
            payload = frame[HEADER_SIZE:-CRC_SIZE]
            return FLAG_SINGLE, 0, payload
        if flag in (FLAG_FIRST, FLAG_MIDDLE, FLAG_LAST):
            index = frame[4]
            payload = frame[SLICED_HEADER_SIZE:-CRC_SIZE]
            # 长度字段约定 = len(payload) + 2（标志 + 索引）
            if length_field != len(payload) + 2:
                raise FrameFormatError(f"分片长度字段不一致: {length_field} != {len(payload)} + 2")
            return flag, index, payload
        raise FrameFormatError(f"非法帧标志: {flag:#04x}")

    def _handle_slice(self, flag: int, index: int, payload: bytes) -> None:
        if flag == FLAG_FIRST:
            if self._sliced is not None:
                raise FrameOrderError("收到新首分片，但上一个分片包尚未重组完成")
            self._sliced = _SlicedState(chunks=bytearray(payload), last_flag=FLAG_FIRST, next_index=(index + 1) & 0xFF)
            return
        if self._sliced is None:
            raise FrameOrderError(f"在首分片之前收到分片（flag={flag:#x}, index={index}）")
        if index != self._sliced.next_index:
            raise FrameOrderError(f"分片索引不连续: 期望 {self._sliced.next_index}, 实际 {index}")
        self._sliced.chunks.extend(payload)
        self._sliced.next_index = (index + 1) & 0xFF
        self._sliced.last_flag = flag
        if flag == FLAG_LAST:
            body = bytes(self._sliced.chunks)
            self._sliced = None
            if len(body) < 2:
                raise FrameFormatError("重组后的 BODY 少于 2 字节（缺少 service_id/command_id）")
            self._on_body(body)


@dataclass
class Packet:
    """一条命令/响应：BODY = service_id(1B) + command_id(1B) + TLV 序列。"""

    service_id: int
    command_id: int
    command: Command

    def encode_payload(self) -> bytes:
        return bytes([self.service_id, self.command_id]) + self.command.encode()

    @classmethod
    def from_payload(cls, body: bytes) -> Packet:
        if len(body) < 2:
            raise FrameFormatError(f"BODY 少于 2 字节: {len(body)}")
        return cls(
            service_id=body[0],
            command_id=body[1],
            command=Command.from_bytes(body[2:]),
        )

    def to_frame(self) -> bytes:
        return encode_frame(self.encode_payload())

    def to_frames(self, max_frame_size: int) -> list[bytes]:
        """按需编码为 1 个非分片帧或多个分片帧。"""
        return fragment_payload(self.encode_payload(), max_frame_size)

    def __repr__(self) -> str:
        return (
            f"Packet(service_id={self.service_id}, command_id={self.command_id}, "
            f"tlvs={[t.tag for t in self.command.tlvs]})"
        )


__all__ = [
    "FLAG_FIRST",
    "FLAG_LAST",
    "FLAG_MIDDLE",
    "FLAG_SINGLE",
    "FRAME_OVERHEAD",
    "FrameCRCError",
    "FrameError",
    "FrameFormatError",
    "FrameOrderError",
    "FrameParser",
    "MAGIC",
    "Packet",
    "crc16_xmodem",
    "encode_frame",
    "encode_sliced_frame",
    "fragment_payload",
]
