"""services/device_config.py 的单元测试：请求构造黄金向量与响应解析。"""

from datetime import datetime, timedelta, timezone

from huawei_gt2.crypto import AuthVersion
from huawei_gt2.frames import Packet
from huawei_gt2.services import ResultCode
from huawei_gt2.services import device_config as dc
from huawei_gt2.tlv import TLV, Command, encode_int


def _packet(sid: int, cid: int, *tlvs: TLV) -> Packet:
    return Packet(service_id=sid, command_id=cid, command=Command(list(tlvs)))


class TestLinkParams:
    def test_request_shape(self):
        packet = dc.LinkParamsCmd.build_request()
        assert (packet.service_id, packet.command_id) == (1, 1)
        # 4 个空值 TLV，tag 1..4
        assert packet.encode_payload() == bytes([1, 1, 1, 0, 2, 0, 3, 0, 4, 0])

    def test_response_parse(self):
        server_nonce = bytes(range(16))
        packet = _packet(
            1,
            1,
            TLV(1, encode_int(2, 2)),
            TLV(2, encode_int(244, 2)),
            TLV(3, encode_int(976, 2)),
            TLV(4, encode_int(20, 2)),
            TLV(5, encode_int(2, 2) + server_nonce),
        )
        link = dc.LinkParamsCmd.parse_response(packet)
        assert link.protocol_version == 2
        assert link.max_frame_size == 244
        assert link.max_link_size == 976
        assert link.connection_interval_ms == 20
        assert link.auth_version == AuthVersion.V2
        assert link.server_nonce == server_nonce


class TestSupportedServices:
    def test_request_contains_client_services(self):
        packet = dc.SupportedServicesCmd.build_request([1, 2, 7])
        assert packet.encode_payload() == bytes([1, 2, 1, 3, 1, 2, 7])

    def test_parse_response(self):
        packet = _packet(1, 2, TLV(2, bytes([1, 7, 12])))
        assert dc.SupportedServicesCmd.parse_response(packet) == [1, 7, 12]


class TestSupportedCommands:
    def test_request_nested_shape(self):
        packet = dc.SupportedCommandsCmd.build_request({1: [4, 8]})
        nested = packet.command.get(0x81)
        assert [t.tag for t in nested.nested()] == [2, 3]

    def test_roundtrip_with_candidates(self):
        candidates = {1: [4, 7, 8]}
        # 构造设备响应：service 1 的 3 个候选全部支持
        inner = Command([TLV(2, bytes([1])), TLV(4, b"\x01\x01\x01")])
        response = _packet(1, 3, TLV(0x81, inner.encode()))
        result = dc.SupportedCommandsCmd.parse_response(response, candidates)
        assert result == {1: [4, 7, 8]}

    def test_partial_support(self):
        candidates = {1: [4, 7, 8]}
        inner = Command([TLV(2, bytes([1])), TLV(4, b"\x01\x00\x01")])
        response = _packet(1, 3, TLV(0x81, inner.encode()))
        assert dc.SupportedCommandsCmd.parse_response(response, candidates) == {1: [4, 8]}


class TestSetTime:
    def test_utc_plus_8(self):
        moment = datetime(2024, 6, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=8)))
        packet = dc.SetTimeCmd.build_request(moment)
        assert packet.command.get(1).value == encode_int(1717214400, 4)
        assert packet.command.get(2).value == b"\x08\x00"

    def test_negative_offset_uses_128_bias(self):
        # UTC-5:30 -> 小时 -6（向下取整）+128 = 134，分钟 30
        moment = datetime(2024, 6, 1, tzinfo=timezone(timedelta(hours=-5, minutes=-30)))
        packet = dc.SetTimeCmd.build_request(moment)
        assert packet.command.get(2).value == bytes([134, 30])

    def test_half_hour_positive(self):
        moment = datetime(2024, 6, 1, tzinfo=timezone(timedelta(hours=5, minutes=30)))
        packet = dc.SetTimeCmd.build_request(moment)
        assert packet.command.get(2).value == bytes([5, 30])

    def test_response_echo(self):
        packet = _packet(1, 5, TLV(1, encode_int(1717214400, 4)))
        assert dc.SetTimeCmd.parse_response(packet) == 1717214400


class TestProductInfo:
    def test_request_tags(self):
        packet = dc.ProductInfoCmd.build_request()
        assert [t.tag for t in packet.command] == sorted(dc.ProductInfoCmd.REQUEST_TAGS)
        assert all(t.value == b"" for t in packet.command)

    def test_parse_response(self):
        packet = _packet(
            1,
            7,
            TLV(2, encode_int(10, 2)),
            TLV(3, b"hw-1.0"),
            TLV(7, b"2.1.0"),
            TLV(9, b"SN123"),
            TLV(10, b"  GT2  "),
            TLV(17, b"Watch GT 2"),
            TLV(20, encode_int(0x1234, 2)),
            TLV(99, b"\xde\xad"),  # 未知 tag 进 extra
        )
        info = dc.ProductInfoCmd.parse_response(packet)
        assert info.product_type == 10
        assert info.hardware_version == "hw-1.0"
        assert info.software_version == "2.1.0"
        assert info.serial_number == "SN123"
        assert info.product_model == "GT2"  # strip 处理
        assert info.device_name == "Watch GT 2"
        assert info.region_code == 0x1234
        assert info.extra == {99: b"\xde\xad"}


class TestBatteryLevel:
    def test_request(self):
        packet = dc.BatteryLevelCmd.build_request()
        assert packet.encode_payload() == bytes([1, 8, 1, 0])

    def test_parse_response(self):
        packet = _packet(1, 8, TLV(1, b"\x55"))
        assert dc.BatteryLevelCmd.parse_response(packet) == 85


class TestSetDateFormat:
    def test_request_nested(self):
        packet = dc.SetDateFormatCmd.build_request(dc.DateFormat.YEAR_FIRST, dc.TimeFormat.HOURS_24)
        nested = packet.command.get(129)
        assert nested.nested() == [TLV(2, b"\x01"), TLV(3, b"\x02")]


class TestBondParams:
    def test_request_fields(self):
        packet = dc.BondParamsCmd.build_request("ABCDEF", "AA:BB:CC:DD:EE:FF")
        assert packet.command.get(3).value == b"ABCDEF"
        assert packet.command.get(4).value == b"\x02"
        assert packet.command.get(7).value == b"AA:BB:CC:DD:EE:FF"
        # 空值 TLV
        assert packet.command.get(1).value == b""
        assert packet.command.get(5).value == b""
        assert packet.command.get(9).value == b""

    def test_parse_response(self):
        packet = _packet(
            1,
            15,
            TLV(1, b"\x01"),
            TLV(2, b"\x00"),
            TLV(4, b"\x02"),
            TLV(5, encode_int(244, 2)),
            TLV(9, encode_int(0x1000, 4)),
        )
        bond = dc.BondParamsCmd.parse_response(packet)
        assert bond.bond_status == 1
        assert bond.bond_status_info == 0
        assert bond.bt_version == 2
        assert bond.max_frame_size == 244
        assert bond.encryption_counter == 0x1000


class TestBond:
    def test_request_structure(self):
        key = bytes(range(16))
        iv = bytes(range(16, 32))
        packet = dc.BondCmd.build_request(AuthVersion.V1, "SERIAL", "6C:B7:49:11:22:33", key, iv)
        assert packet.command.get(1).value == b""
        assert packet.command.get(3).value == b"\x00"
        assert packet.command.get(5).value == b"SERIAL"
        assert packet.command.get(7).value == iv
        bonding_key = packet.command.get(6).value
        # CBC 加密 16B 密钥（整块填充后为 32B）
        assert len(bonding_key) == 32
        # 绑定密钥可解密还原（AES-CBC + MAC 派生密钥）
        from huawei_gt2.crypto import create_secret_key, decrypt_cbc

        derived = create_secret_key(AuthVersion.V1, "6C:B7:49:11:22:33")
        assert decrypt_cbc(bonding_key, derived, iv) == key


class TestAuth:
    def test_request_nonce_layout(self):
        challenge = bytes(range(32))
        client_nonce = bytes(range(16, 32))
        packet = dc.AuthCmd.build_request(AuthVersion.V2, challenge, client_nonce)
        assert packet.command.get(1).value == challenge
        assert packet.command.get(2).value == encode_int(2, 2) + client_nonce

    def test_parse_response(self):
        answer = bytes(range(32))
        packet = _packet(1, 19, TLV(1, answer))
        assert dc.AuthCmd.parse_response(packet) == answer


class TestResultCode:
    def test_values(self):
        assert ResultCode.OK == 100000
        assert ResultCode.ERROR == 100009
