"""DeviceConfig 服务（service_id=1）的命令定义。

覆盖命令：1/1 链路参数、1/2 支持的服务、1/3 支持的命令、1/4 日期格式、
1/5 设置时间、1/7 产品信息、1/8 电量；另含握手所需的 1/14 绑定、
1/15 绑定参数、1/19 认证。

协议出处（命令/标签为协议事实，可自由使用；来源 URL 见各命令 docstring）：
- https://github.com/zyv/huawei-lpv2/wiki/Service:-DeviceConfig
- https://github.com/zyv/huawei-lpv2/blob/master/huawei/services/device_config.py（MIT）
- Gadgetbridge app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/packets/DeviceConfig.java
  （AGPL-3.0，https://codeberg.org/Freeyourgadget/Gadgetbridge，仅阅读理解后自行实现）

标注 [真机验证] 的行为尚未在真机上确认。
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import IntEnum

from ..crypto import AuthVersion
from ..frames import Packet
from ..tlv import TLV, Command, decode_int, encode_int
from . import TAG_RESULT
from .base import CommandSpec


# ---------------------------------------------------------------------------
# 1/1 链路参数协商
# ---------------------------------------------------------------------------
@dataclass
class LinkParams:
    """1/1 响应解析结果。"""

    protocol_version: int
    max_frame_size: int
    max_link_size: int
    connection_interval_ms: int
    auth_version: AuthVersion
    server_nonce: bytes


class LinkParamsCmd(CommandSpec):
    """1/1 链路参数（huawei-lpv2 wiki/Wire-protocol + device_config.py）。"""

    service_id = 1
    command_id = 1
    encrypted = False

    class Tags:
        PROTOCOL_VERSION = 1
        MAX_FRAME_SIZE = 2
        MAX_LINK_SIZE = 3
        CONNECTION_INTERVAL = 4
        SERVER_NONCE = 5  # 值 = auth_version(2B) + server_nonce(16B)
        PATH_EXTEND_NUMBER = 6  # 与 BTVersion==0 相关，暂不解析

    @classmethod
    def build_request(cls) -> Packet:
        # 请求为 4 个空值 TLV（tag 1..4）
        return cls._empty_packet(
            cls.Tags.PROTOCOL_VERSION,
            cls.Tags.MAX_FRAME_SIZE,
            cls.Tags.MAX_LINK_SIZE,
            cls.Tags.CONNECTION_INTERVAL,
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> LinkParams:
        c = packet.command
        nonce_tlv = c.get(cls.Tags.SERVER_NONCE)
        if len(nonce_tlv.value) != 18:
            raise ValueError(f"server nonce 长度异常: {len(nonce_tlv.value)}（期望 18 = 2B 版本 + 16B nonce）")
        return LinkParams(
            protocol_version=decode_int(c.get(cls.Tags.PROTOCOL_VERSION).value),
            max_frame_size=decode_int(c.get(cls.Tags.MAX_FRAME_SIZE).value),
            max_link_size=decode_int(c.get(cls.Tags.MAX_LINK_SIZE).value),
            connection_interval_ms=decode_int(c.get(cls.Tags.CONNECTION_INTERVAL).value),
            auth_version=AuthVersion(decode_int(nonce_tlv.value[:2])),
            server_nonce=nonce_tlv.value[2:],
        )


# ---------------------------------------------------------------------------
# 1/2 支持的服务
# ---------------------------------------------------------------------------
class SupportedServicesCmd(CommandSpec):
    """1/2 支持的服务（Gadgetbridge packets/DeviceConfig.java SupportedServices）。

    请求 tag1 = 客户端声明支持的服务 ID 列表；
    响应 tag2 = 设备支持的服务 ID 列表。
    设备也可能主动推送 tag1（未实现，见 TODO）。[真机验证]
    """

    service_id = 1
    command_id = 2
    encrypted = True

    class Tags:
        CLIENT_SERVICES = 1
        DEVICE_SERVICES = 2

    @classmethod
    def build_request(cls, client_services: list[int] | None = None) -> Packet:
        if client_services is None:
            # Gadgetbridge knownSupportedServices（协议事实）
            client_services = [
                0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
                0x0E, 0x0F, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19,
                0x1A, 0x1B, 0x1D, 0x20, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2A, 0x2B,
                0x2D, 0x2E, 0x30, 0x32, 0x33, 0x34, 0x35,
            ]
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.CLIENT_SERVICES, bytes(client_services))]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> list[int]:
        return list(packet.command.get(cls.Tags.DEVICE_SERVICES).value)


# ---------------------------------------------------------------------------
# 1/3 支持的命令
# ---------------------------------------------------------------------------
class SupportedCommandsCmd(CommandSpec):
    """1/3 支持的命令（Gadgetbridge packets/DeviceConfig.java SupportedCommands）。

    请求：嵌套 tag 0x81，内部为若干 (tag2=service_id, tag3=命令 ID 列表) 对。
    响应：嵌套 tag 0x81，内部为若干 (tag2=service_id, tag4=0/1 标志列表) 对；
    标志列表与「该服务的候选命令表」对齐——设备并不直接回传命令 ID，
    需要用候选表把标志位映射回命令 ID（Gadgetbridge 内置 commandsPerService 表）。[真机验证]
    """

    service_id = 1
    command_id = 3
    encrypted = True

    class Tags:
        NESTED = 0x81
        SERVICE = 2
        COMMANDS = 3
        FLAGS = 4

    @classmethod
    def build_request(cls, commands_per_service: dict[int, list[int]] | None = None) -> Packet:
        """commands_per_service: {service_id: [命令 ID...]}; 缺省只查询 service 1 的基础命令。"""
        if commands_per_service is None:
            commands_per_service = {1: [4, 7, 8]}
        inner = Command()
        for service, commands in sorted(commands_per_service.items()):
            inner.append(TLV(cls.Tags.SERVICE, bytes([service])))
            inner.append(TLV(cls.Tags.COMMANDS, bytes(commands)))
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.NESTED, inner.encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet, candidates: dict[int, list[int]] | None = None) -> dict[int, list[int]]:
        """把标志列表映射回命令 ID。candidates 与请求时的候选表一致。

        返回 {service_id: [支持的命令 ID...]}。若未提供 candidates，则原样返回
        标志列表（以 {service_id: [-flags...]} 形式，负数表示原始标志）。
        """
        nested = packet.command.get(cls.Tags.NESTED)
        result: dict[int, list[int]] = {}
        current_service: int | None = None
        for tlv in nested.nested():
            if tlv.tag == cls.Tags.SERVICE:
                current_service = tlv.value[0] if tlv.value else None
            elif tlv.tag == cls.Tags.FLAGS:
                if current_service is None:
                    raise ValueError("1/3 响应中出现 FLAGS 但没有前置 SERVICE")
                if candidates and current_service in candidates:
                    table = candidates[current_service]
                    supported = [cmd for i, cmd in enumerate(table) if i < len(tlv.value) and tlv.value[i] == 1]
                    result[current_service] = supported
                else:
                    result[current_service] = [-b for b in tlv.value]
            else:
                raise ValueError(f"1/3 响应中出现未知 tag 0x{tlv.tag:02X}")
        return result


# ---------------------------------------------------------------------------
# 1/4 日期格式
# ---------------------------------------------------------------------------
class DateFormat(IntEnum):
    YEAR_FIRST = 1
    MONTH_FIRST = 2
    DAY_FIRST = 3


class TimeFormat(IntEnum):
    HOURS_12 = 1
    HOURS_24 = 2


class SetDateFormatCmd(CommandSpec):
    """1/4 日期格式（huawei-lpv2 device_config.set_date_format；GB DeviceConfig.DateFormat）。

    请求：嵌套 tag 129(0x81)，内部 tag2=日期格式(1B)、tag3=时间格式(1B)。
    """

    service_id = 1
    command_id = 4
    encrypted = True

    class Tags:
        NESTED = 129
        DATE_FORMAT = 2
        TIME_FORMAT = 3

    @classmethod
    def build_request(cls, date_format: DateFormat, time_format: TimeFormat) -> Packet:
        inner = Command(
            [
                TLV(cls.Tags.DATE_FORMAT, encode_int(int(date_format), 1)),
                TLV(cls.Tags.TIME_FORMAT, encode_int(int(time_format), 1)),
            ]
        )
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.NESTED, inner.encode())]),
        )


# ---------------------------------------------------------------------------
# 1/5 设置时间
# ---------------------------------------------------------------------------
class SetTimeCmd(CommandSpec):
    """1/5 设置时间（huawei-lpv2 device_config.set_time；GB DeviceConfig.TimeRequest）。

    请求：tag1 = Unix 时间戳（4B 大端）、tag2 = 时区（2B：小时 1B + 分钟 1B）。
    时区编码（huawei-lpv2）：负时区小时数按 abs(hours)+128 编码，分钟为正数
    （例如 UTC-5:30 -> 6+128, 30）。Gadgetbridge 的分钟编码带符号，两种编码
    依设备可能不同。[真机验证]
    响应：可能回显 tag1 = 设备时间戳；无 tag1 时以 tag127 结果码为准。
    """

    service_id = 1
    command_id = 5
    encrypted = True

    class Tags:
        TIMESTAMP = 1
        ZONE_OFFSET = 2
        TIMEZONE_ID = 3  # Gadgetbridge 还会发送时区 ID 字符串（可选）

    @classmethod
    def build_request(cls, moment: datetime | None = None) -> Packet:
        moment = moment or datetime.now(timezone.utc).astimezone()
        timestamp = int(moment.timestamp())
        offset_seconds = moment.utcoffset().total_seconds() if moment.utcoffset() is not None else 0
        # 向下取整到整小时，分钟恒为非负（huawei-lpv2 编码方式）
        hours = int(offset_seconds // 3600)
        minutes = int(abs(offset_seconds) % 3600 // 60)
        if hours < 0:
            hours_byte = abs(hours) + 128
        else:
            hours_byte = hours
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command(
                [
                    TLV(cls.Tags.TIMESTAMP, encode_int(timestamp, 4)),
                    TLV(cls.Tags.ZONE_OFFSET, bytes([hours_byte, minutes])),
                ]
            ),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> int | None:
        tlv = packet.command.find(cls.Tags.TIMESTAMP)
        return decode_int(tlv.value) if tlv is not None else None


# ---------------------------------------------------------------------------
# 1/7 产品信息
# ---------------------------------------------------------------------------
@dataclass
class ProductInfo:
    """1/7 响应解析结果（仅解析设备实际返回的 tag）。"""

    bt_version: int | None = None
    product_type: int | None = None
    hardware_version: str | None = None
    software_version: str | None = None
    serial_number: str | None = None
    product_model: str | None = None
    device_name: str | None = None
    region_code: int | None = None
    extra: dict[int, bytes] | None = None


class ProductInfoCmd(CommandSpec):
    """1/7 产品信息（huawei-lpv2 request_product_info；GB DeviceConfig.ProductInfo）。

    请求：一组空值 TLV；不同设备接受的 tag 集合不同（GB 非 AW 设备请求
    {1,2,7,9,10,17(0x11),...}，huawei-lpv2 请求 0..13）。这里取两者并集，
    设备会忽略不认识的 tag。[真机验证]
    """

    service_id = 1
    command_id = 7
    encrypted = True

    class Tags:
        BT_VERSION = 1
        PRODUCT_TYPE = 2  # 整数
        HARDWARE_VERSION = 3
        SOFTWARE_VERSION = 7
        SERIAL_NUMBER = 9
        PRODUCT_MODEL = 10
        EMMC_ID = 11
        HEALTH_APP_SUPPORT = 13  # 整数
        PACKAGE_NAME = 15
        DEVICE_NAME = 17  # 0x11
        REGION_CODE = 20  # 0x14，整数

    # 请求的 tag 集合（GB 与 huawei-lpv2 的并集）
    REQUEST_TAGS = (1, 2, 3, 7, 9, 10, 11, 13, 15, 17, 20)

    INT_TAGS = {2, 13, 20}
    STR_TAGS = {3, 7, 9, 10, 15, 17}

    @classmethod
    def build_request(cls, tags: tuple[int, ...] | None = None) -> Packet:
        return cls._empty_packet(*(tags or cls.REQUEST_TAGS))

    @classmethod
    def parse_response(cls, packet: Packet) -> ProductInfo:
        info = ProductInfo(extra={})
        for tlv in packet.command:
            tag, value = tlv.tag, tlv.value
            if tag == cls.Tags.BT_VERSION:
                info.bt_version = decode_int(value)
            elif tag == cls.Tags.PRODUCT_TYPE:
                info.product_type = decode_int(value)
            elif tag == cls.Tags.HARDWARE_VERSION:
                info.hardware_version = value.decode("utf-8", "replace")
            elif tag == cls.Tags.SOFTWARE_VERSION:
                info.software_version = value.decode("utf-8", "replace")
            elif tag == cls.Tags.SERIAL_NUMBER:
                info.serial_number = value.decode("utf-8", "replace")
            elif tag == cls.Tags.PRODUCT_MODEL:
                info.product_model = value.decode("utf-8", "replace").strip()
            elif tag == cls.Tags.DEVICE_NAME:
                info.device_name = value.decode("utf-8", "replace")
            elif tag == cls.Tags.REGION_CODE:
                info.region_code = decode_int(value)
            elif tag == TAG_RESULT:
                continue  # 结果码由 client 层统一校验
            else:
                if info.extra is not None:
                    info.extra[tag] = value
        return info


# ---------------------------------------------------------------------------
# 1/8 电量
# ---------------------------------------------------------------------------
class BatteryLevelCmd(CommandSpec):
    """1/8 电量（huawei-lpv2 request_battery_level/process_battery_level；GB BatteryLevel）。

    请求：tag1 空值；响应：tag1 = 电量百分比（1B），可选 tag2 = 多通道电量、
    tag3 = 状态。
    """

    service_id = 1
    command_id = 8
    encrypted = True

    class Tags:
        GET_STATUS = 1
        MULTI_LEVEL = 2
        STATUS = 3

    @classmethod
    def build_request(cls) -> Packet:
        return cls._empty_packet(cls.Tags.GET_STATUS)

    @classmethod
    def parse_response(cls, packet: Packet) -> int:
        return decode_int(packet.command.get(cls.Tags.GET_STATUS).value)


# ---------------------------------------------------------------------------
# 1/15 绑定参数
# ---------------------------------------------------------------------------
@dataclass
class BondParams:
    """1/15 响应解析结果。"""

    bond_status: int
    bond_status_info: int
    bt_version: int
    max_frame_size: int
    encryption_counter: int


class BondParamsCmd(CommandSpec):
    """1/15 绑定参数（huawei-lpv2 request_bond_params/process_bond_params）。"""

    service_id = 1
    command_id = 15
    encrypted = False

    class Tags:
        STATUS = 1
        STATUS_INFO = 2
        CLIENT_SERIAL = 3
        BT_VERSION = 4
        MAX_FRAME_SIZE = 5
        CLIENT_MAC_ADDRESS = 7
        ENCRYPTION_COUNTER = 9

    @classmethod
    def build_request(cls, client_serial: str, client_mac: str) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command(
                [
                    TLV(cls.Tags.STATUS),
                    TLV(cls.Tags.CLIENT_SERIAL, client_serial.encode("ascii")),
                    TLV(cls.Tags.BT_VERSION, b"\x02"),
                    TLV(cls.Tags.MAX_FRAME_SIZE),
                    TLV(cls.Tags.CLIENT_MAC_ADDRESS, client_mac.encode("ascii")),
                    TLV(cls.Tags.ENCRYPTION_COUNTER),
                ]
            ),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> BondParams:
        c = packet.command
        return BondParams(
            bond_status=decode_int(c.get(cls.Tags.STATUS).value),
            bond_status_info=decode_int(c.get(cls.Tags.STATUS_INFO).value),
            bt_version=decode_int(c.get(cls.Tags.BT_VERSION).value),
            max_frame_size=decode_int(c.get(cls.Tags.MAX_FRAME_SIZE).value),
            encryption_counter=decode_int(c.get(cls.Tags.ENCRYPTION_COUNTER).value),
        )


# ---------------------------------------------------------------------------
# 1/14 绑定
# ---------------------------------------------------------------------------
class BondCmd(CommandSpec):
    """1/14 绑定（huawei-lpv2 request_bond；GB DeviceConfig.Bond.Request）。

    请求：tag1 空值（绑定请求）、tag3=0x00（请求码）、tag5=客户端序列号、
    tag6=绑定密钥（连接密钥用设备 MAC 派生密钥加密后的结果）、tag7=IV。
    响应：tag2 = 绑定状态（0x01 表示成功）。[真机验证]
    """

    service_id = 1
    command_id = 14
    encrypted = False

    class Tags:
        BOND_REQUEST = 1
        STATUS = 2
        REQUEST_CODE = 3
        CLIENT_SERIAL = 5
        BONDING_KEY = 6
        INIT_VECTOR = 7

    @classmethod
    def build_request(
        cls,
        auth_version: AuthVersion,
        client_serial: str,
        device_mac: str,
        key: bytes,
        iv: bytes,
    ) -> Packet:
        bonding_key = _create_bonding_key(auth_version, device_mac, key, iv)
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command(
                [
                    TLV(cls.Tags.BOND_REQUEST),
                    TLV(cls.Tags.REQUEST_CODE, b"\x00"),
                    TLV(cls.Tags.CLIENT_SERIAL, client_serial.encode("ascii")),
                    TLV(cls.Tags.BONDING_KEY, bonding_key),
                    TLV(cls.Tags.INIT_VECTOR, iv),
                ]
            ),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> int:
        return decode_int(packet.command.get(cls.Tags.STATUS).value)


# ---------------------------------------------------------------------------
# 1/19 认证
# ---------------------------------------------------------------------------
class AuthCmd(CommandSpec):
    """1/19 认证（huawei-lpv2 request_authentication；GB DeviceConfig.Auth + GetAuthRequest）。

    请求：tag1 = 挑战摘要（32B，digest_challenge 的 64B 结果取前 32B——GB
    GetAuthRequest.java 第 79-81 行）、tag2 = auth_version(2B) + client_nonce(16B)。
    响应：tag1 = 设备应答摘要（32B，应等于 digest_response）。
    """

    service_id = 1
    command_id = 19
    encrypted = False

    class Tags:
        CHALLENGE = 1
        NONCE = 2
        AUTH_ALGO = 3  # 仅 HiChainLite（authMode==0x02）使用，暂不支持

    @classmethod
    def build_request(cls, auth_version: AuthVersion, challenge: bytes, client_nonce: bytes) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command(
                [
                    TLV(cls.Tags.CHALLENGE, challenge),
                    TLV(cls.Tags.NONCE, encode_int(int(auth_version), 2) + client_nonce),
                ]
            ),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> bytes:
        return packet.command.get(cls.Tags.CHALLENGE).value


def _create_bonding_key(auth_version: AuthVersion, device_mac: str, key: bytes, iv: bytes) -> bytes:
    """用 MAC 派生密钥对连接密钥做 AES-CBC 加密（huawei-lpv2 create_bonding_key）。"""
    from ..crypto import create_secret_key, encrypt_cbc  # 局部导入避免文档可读性问题

    return encrypt_cbc(key, create_secret_key(auth_version, device_mac), iv)
