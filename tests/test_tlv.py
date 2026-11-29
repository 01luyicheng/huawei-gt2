"""tlv.py 的单元测试：VarInt 黄金向量、TLV 往返、嵌套、错误分支。"""

import pytest

from huawei_gt2.tlv import (
    TLV,
    Command,
    TLVError,
    decode_int,
    encode_int,
    varint_decode,
    varint_encode,
)


class TestVarInt:
    # 黄金向量出处：huawei-lpv2 test_protocol.py（MIT）
    INTS = [0, 1, 127, 128, 8193, 16383, 16384]
    BYTES = [b"\x00", b"\x01", b"\x7F", b"\x81\x00", b"\xC0\x01", b"\xFF\x7F", b"\x81\x80\x00"]

    def test_golden_vectors(self):
        assert [varint_encode(i) for i in self.INTS] == self.BYTES

    def test_decode(self):
        assert [varint_decode(b)[0] for b in self.BYTES] == self.INTS

    def test_roundtrip_0_100000(self):
        for i in range(100000):
            value, consumed = varint_decode(varint_encode(i))
            assert value == i
            assert consumed == len(varint_encode(i))

    def test_decode_with_offset(self):
        data = b"\x7f" + b"\x81\x00"
        assert varint_decode(data, offset=0) == (127, 1)
        assert varint_decode(data, offset=1) == (128, 2)

    def test_truncated(self):
        with pytest.raises(TLVError):
            varint_decode(b"\x81")

    def test_negative_rejected(self):
        with pytest.raises(TLVError):
            varint_encode(-1)


class TestInt:
    def test_roundtrip(self):
        for i in range(0, 70000, 97):
            assert decode_int(encode_int(i, 4)) == i

    def test_lengths(self):
        assert encode_int(0x1234, 2) == b"\x12\x34"
        assert encode_int(100000, 4) == b"\x00\x01\x86\xa0"
        assert encode_int(1, 1) == b"\x01"

    def test_negative_rejected(self):
        with pytest.raises(TLVError):
            encode_int(-1)


class TestTLV:
    def test_encode_golden(self):
        # 黄金向量出处：huawei-lpv2 test_protocol.py（MIT）
        assert TLV(tag=1, value=b"abc").encode() == b"\x01\x03abc"

    def test_empty_value(self):
        tlv = TLV(tag=7)
        assert tlv.encode() == b"\x07\x00"
        decoded, end = TLV.decode_prefix(tlv.encode())
        assert decoded == tlv
        assert end == len(tlv.encode())

    def test_multi_byte_length(self):
        value = b"x" * 200
        tlv = TLV(tag=0x7F, value=value)
        decoded, _ = TLV.decode_prefix(tlv.encode())
        assert decoded == tlv

    def test_nested_flag(self):
        assert TLV(0x01).is_nested is False
        assert TLV(0x81).is_nested is True
        inner = TLV(1, b"a")
        outer = TLV(0x81, inner.encode())
        assert outer.nested() == [inner]

    def test_nested_on_plain_tag_raises(self):
        with pytest.raises(TLVError):
            TLV(0x01, b"\x01\x03abc").nested()

    def test_decode_all_multiple(self):
        data = TLV(1, b"a").encode() + TLV(2, b"bb").encode() + TLV(3).encode()
        assert [t.tag for t in TLV.decode_all(data)] == [1, 2, 3]

    def test_truncated_value(self):
        with pytest.raises(TLVError):
            TLV.decode_prefix(b"\x01\x05ab")

    def test_as_int_as_str(self):
        assert TLV(1, encode_int(0x01A0, 2)).as_int() == 0x01A0
        assert TLV(2, b"abc").as_str() == "abc"


class TestCommand:
    def test_encode(self):
        cmd = Command([TLV(1, b"abc"), TLV(2, b"cde")])
        assert cmd.encode() == b"\x01\x03abc\x02\x03cde"

    def test_from_bytes(self):
        # 黄金向量出处：huawei-lpv2 test_protocol.py（MIT）
        cmd = Command.from_bytes(bytes.fromhex("010002000300 0400".replace(" ", "")))
        assert len(cmd) == 4
        assert [t.tag for t in cmd] == [1, 2, 3, 4]
        assert all(t.value == b"" for t in cmd)

    def test_lookup(self):
        cmd = Command([TLV(1, b"a"), TLV(2, b"b")])
        assert cmd.get(2).value == b"b"
        assert 1 in cmd
        assert 3 not in cmd
        assert cmd.find(3) is None
        with pytest.raises(KeyError):
            cmd.get(3)
