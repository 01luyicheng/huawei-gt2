"""frames.py 的单元测试：CRC 黄金向量、帧编解码、分片与流式重组。"""

import binascii

import pytest

from huawei_gt2.frames import (
    FLAG_FIRST,
    FLAG_LAST,
    FLAG_MIDDLE,
    FLAG_SINGLE,
    FrameCRCError,
    FrameFormatError,
    FrameOrderError,
    FrameParser,
    Packet,
    crc16_xmodem,
    encode_frame,
    encode_sliced_frame,
    fragment_payload,
)
from huawei_gt2.tlv import TLV, Command


class TestCRC:
    def test_standard_vector(self):
        # 经典 CRC-16/XMODEM 校验向量
        assert crc16_xmodem(b"123456789") == 0x31C3

    def test_matches_binascii_crc_hqx(self):
        # 与标准库对照（CRC-CCITT/XMODEM 等价性）
        for data in (b"", b"\x5a", b"hello world", bytes(range(256)) * 3):
            assert crc16_xmodem(data) == binascii.crc_hqx(data, 0)

    def test_incremental_matches_bulk(self):
        data = bytes(range(200)) * 5
        bulk = crc16_xmodem(data)
        split = crc16_xmodem(data[300:], crc16_xmodem(data[:300]))
        assert bulk == split


class TestFrameEncode:
    def test_golden_frame(self):
        # 黄金向量出处：huawei-lpv2 test_protocol.py TestPacket（MIT）
        packet = Packet(service_id=1, command_id=2, command=Command([TLV(3, b"abc")]))
        assert packet.to_frame() == bytes.fromhex("5A000800010203036162 63E1D3".replace(" ", ""))

    def test_roundtrip(self):
        body = bytes([1, 5]) + TLV(1, b"\x11\x22\x33").encode()
        frame = encode_frame(body)
        assert frame[0] == 0x5A
        assert int.from_bytes(frame[1:3], "big") == len(body) + 1
        assert frame[3] == FLAG_SINGLE
        results: list[bytes] = []
        parser = FrameParser(results.append)
        parser.feed(frame)
        assert results == [body]

    def test_empty_body_rejected(self):
        with pytest.raises(FrameFormatError):
            encode_frame(b"")

    def test_oversized_body_rejected(self):
        with pytest.raises(FrameFormatError):
            encode_frame(b"\x01\x02" + b"x" * 0xFFFF)


class TestSlicedEncode:
    def _body(self, size: int) -> bytes:
        # 确定性伪随机数据
        return bytes((i * 7 + 3) % 256 for i in range(size))

    def test_short_body_not_sliced(self):
        body = self._body(50)
        assert fragment_payload(body, 244) == [encode_frame(body)]

    def test_flags_and_index(self):
        body = self._body(500)
        frames = fragment_payload(body, 100)
        assert len(frames) >= 5
        flags = []
        indexes = []
        for f in frames:
            assert f[0] == 0x5A
            flags.append(f[3])
            indexes.append(f[4])
        assert flags[0] == FLAG_FIRST
        assert flags[-1] == FLAG_LAST
        assert flags[1:-1] == [FLAG_MIDDLE] * len(flags[1:-1])
        assert indexes == list(range(len(frames)))

    def test_each_frame_size_respects_limit(self):
        body = self._body(1000)
        limit = 64
        for f in fragment_payload(body, limit):
            assert len(f) <= limit

    def test_roundtrip_via_parser(self):
        body = self._body(777)
        results: list[bytes] = []
        parser = FrameParser(results.append)
        for f in fragment_payload(body, 40):
            parser.feed(f)
        assert results == [body]


class TestFrameParser:
    """流式重组：粘包、半包、错误分支。"""

    def test_multiple_frames_single_feed(self):
        b1 = bytes([1, 5, 0x01, 0x02])
        b2 = bytes([1, 8, 0x55])
        f1, f2 = encode_frame(b1), encode_frame(b2)
        results = []
        parser = FrameParser(results.append)
        parser.feed(f1 + f2)
        assert results == [b1, b2]

    def test_partial_feed(self):
        body = bytes([7, 7]) + b"payload"
        frame = encode_frame(body)
        results = []
        parser = FrameParser(results.append)
        for i in range(len(frame)):  # 一个字节一个字节喂
            parser.feed(frame[i : i + 1])
        assert results == [body]

    def test_sliced_interleaved_with_single(self):
        # 单包与分片包交叉到达（分片包在重组完成前不应影响其他单包解析）
        sliced_body = bytes((i * 13) % 256 for i in range(300))
        sliced_frames = fragment_payload(sliced_body, 50)
        single_body = bytes([9, 9, 0xAA])
        results = []
        parser = FrameParser(results.append)
        # 首分片 + 单包 + 剩余分片
        parser.feed(sliced_frames[0])
        parser.feed(encode_frame(single_body))
        for f in sliced_frames[1:]:
            parser.feed(f)
        # 单包在喂入时即完成；分片包在尾分片到达时才完成
        assert results == [single_body, sliced_body]

    def test_bad_crc(self):
        frame = bytearray(encode_frame(bytes([1, 2, 3])))
        frame[-1] ^= 0xFF
        parser = FrameParser(lambda b: None)
        with pytest.raises(FrameCRCError):
            parser.feed(bytes(frame))

    def test_bad_magic(self):
        parser = FrameParser(lambda b: None)
        with pytest.raises(FrameFormatError):
            parser.feed(b"\x00\x01\x02\x03\x04")

    def test_bad_flag(self):
        parser = FrameParser(lambda b: None)
        # 标志字节 0x07 非法：手工构造并补 CRC
        from huawei_gt2.frames import crc16_xmodem

        payload = bytes([1, 1])
        head = bytes([0x5A]) + (len(payload) + 1).to_bytes(2, "big") + b"\x07" + payload
        bad = head + crc16_xmodem(head).to_bytes(2, "big")
        with pytest.raises(FrameFormatError):
            parser.feed(bad)

    def test_middle_before_first(self):
        parser = FrameParser(lambda b: None)
        with pytest.raises(FrameOrderError):
            parser.feed(encode_sliced_frame(FLAG_MIDDLE, 1, b"data"))

    def test_index_gap(self):
        parser = FrameParser(lambda b: None)
        parser.feed(encode_sliced_frame(FLAG_FIRST, 0, b"head"))
        with pytest.raises(FrameOrderError):
            parser.feed(encode_sliced_frame(FLAG_LAST, 5, b"tail"))

    def test_new_first_slice_while_slicing(self):
        # 上一个分片包未完成时又收到新首分片 -> 报错
        parser = FrameParser(lambda b: None)
        parser.feed(encode_sliced_frame(FLAG_FIRST, 0, b"head"))
        with pytest.raises(FrameOrderError):
            parser.feed(encode_sliced_frame(FLAG_FIRST, 0, b"another"))

    def test_packet_from_payload(self):
        packet = Packet.from_payload(bytes([1, 5]) + TLV(2, b"\x01\x02").encode())
        assert packet.service_id == 1
        assert packet.command_id == 5
        assert packet.command.get(2).value == b"\x01\x02"

    def test_packet_to_frames_roundtrip(self):
        packet = Packet(service_id=1, command_id=7, command=Command([TLV(3, b"v" * 400)]))
        frames = packet.to_frames(max_frame_size=64)
        assert len(frames) > 1
        results = []
        parser = FrameParser(results.append)
        for f in frames:
            parser.feed(f)
        assert results == [packet.encode_payload()]
