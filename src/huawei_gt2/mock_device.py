"""模拟手表（MockWatch）：在内存中实现 LPv2 设备侧行为。

用途：
- tests/ 的离线全流程测试（握手 + 业务命令）；
- CLI 的 --mock 演示模式。

实现范围（normal mode 握手 + DeviceConfig 基础命令）：
- 1/1 链路参数、1/19 认证（校验挑战摘要）、1/15 绑定参数、1/14 绑定；
- 1/2 支持的服务、1/3 支持的命令、1/4 日期格式、1/5 设置时间、
  1/7 产品信息（响应足够大可触发分片）、1/8 电量。

注意：MockWatch 是「测试替身」，其行为按协议文档实现，不代表真机的
全部细节（例如错误分支的处理方式）。
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone

from .crypto import (
    AuthVersion,
    decrypt_payload,
    digest_challenge,
    digest_response,
    encrypt_payload,
    generate_nonce,
    next_iv,
)
from .frames import DEFAULT_MAX_FRAME_SIZE, FrameParser, Packet, fragment_payload
from .services import TAG_CIPHER_TEXT, TAG_ENCRYPTION, TAG_INIT_VECTOR, TAG_RESULT, ResultCode
from .tlv import TLV, Command, decode_int, encode_int
from .transport import MockTransport

logger = logging.getLogger(__name__)


class MockWatch:
    """与 Gt2Client 通过一对 MockTransport 互联的模拟设备。"""

    def __init__(
        self,
        auth_version: AuthVersion = AuthVersion.V2,
        key: bytes | None = None,
        device_mac: str = "6C:B7:49:11:22:33",
        bond_status: int = 1,  # 1 = 已绑定（客户端将跳过 1/14）
        max_frame_size: int = DEFAULT_MAX_FRAME_SIZE,
        battery_level: int = 85,
        use_gcm: bool = False,
        supported_services: list[int] | None = None,
    ) -> None:
        self.transport = MockTransport("mock-watch", mtu=max_frame_size)
        self.transport.data_handler = self._on_transport_data
        self._parser = FrameParser(self._on_body)

        self.auth_version = auth_version
        self.key = key if key is not None else generate_nonce()
        self.device_mac = device_mac
        self.bond_status = bond_status
        self.max_frame_size = max_frame_size
        self.battery_level = battery_level
        self.use_gcm = use_gcm
        self.supported_services = supported_services or [1, 2, 3, 7, 8, 12]

        self.server_nonce = generate_nonce()
        self._encryption_counter = 0x1000  # 设备侧行计数器起始值（任意）
        self.device_time: datetime | None = None
        self.date_format: int | None = None
        self.time_format: int | None = None

        # 收到的（已解密）请求日志，供测试断言
        self.requests: list[Packet] = []
        # 收到但未处理的包（异常场景）
        self.unhandled: list[Packet] = []
        self._tasks: list[asyncio.Task] = []

    # ------------------------------------------------------------------
    def _on_transport_data(self, data: bytes) -> None:
        self._parser.feed(data)

    def _on_body(self, body: bytes) -> None:
        try:
            packet = Packet.from_payload(body)
            packet = self._maybe_decrypt(packet)
        except Exception as exc:  # noqa: BLE001 — 解密失败时按协议回 FAILURE
            logger.warning("MockWatch: 请求解密失败: %s", exc)
            self._send(
                Packet(body[0], body[1], Command([self._result_tlv(ResultCode.FAILURE)])),
                encrypted=False,
            )
            return
        self.requests.append(packet)
        handler = {
            (1, 1): self._handle_link_params,
            (1, 19): self._handle_auth,
            (1, 15): self._handle_bond_params,
            (1, 14): self._handle_bond,
            (1, 2): self._handle_supported_services,
            (1, 3): self._handle_supported_commands,
            (1, 4): self._handle_set_date_format,
            (1, 5): self._handle_set_time,
            (1, 7): self._handle_product_info,
            (1, 8): self._handle_battery,
            (15, 9): self._handle_weather_start,
            (15, 5): self._handle_weather_unit,
            (15, 2): self._handle_weather_support,
            (15, 6): self._handle_weather_extended,
            (15, 10): self._handle_weather_sunmoon,
            (15, 1): self._handle_weather_current,
            (15, 8): self._handle_weather_forecast,
            (15, 4): self._handle_weather_device,
        }.get((packet.service_id, packet.command_id))
        if handler is None:
            logger.warning("MockWatch 未实现命令 %d/%d", packet.service_id, packet.command_id)
            self.unhandled.append(packet)
            return
        try:
            handler(packet)
        except Exception:  # noqa: BLE001 — 处理异常时回 FAILURE
            logger.exception("MockWatch: 处理命令 %d/%d 异常", packet.service_id, packet.command_id)
            fail = Packet(packet.service_id, packet.command_id, Command([self._result_tlv(ResultCode.FAILURE)]))
            self._send(fail, encrypted=False)

    def _maybe_decrypt(self, packet: Packet) -> Packet:
        cipher_tlv = packet.command.find(TAG_CIPHER_TEXT)
        if cipher_tlv is None:
            return packet
        iv = packet.command.find(TAG_INIT_VECTOR).value
        plain = decrypt_payload(cipher_tlv.value, self.key, iv, self.use_gcm)
        return Packet(packet.service_id, packet.command_id, Command.from_bytes(plain))

    # ------------------------------------------------------------------
    def _send(self, packet: Packet, encrypted: bool) -> None:
        """发送响应（可能为多个分片帧）；通过事件循环任务异步投递。"""
        command = packet.command
        if encrypted:
            self._encryption_counter, iv = next_iv(self._encryption_counter)
            cipher = encrypt_payload(command.encode(), self.key, iv, self.use_gcm)
            command = Command(
                [
                    TLV(TAG_ENCRYPTION, b"\x01"),
                    TLV(TAG_INIT_VECTOR, iv),
                    TLV(TAG_CIPHER_TEXT, cipher),
                ]
            )
        payload = bytes([packet.service_id, packet.command_id]) + command.encode()
        loop = asyncio.get_running_loop()
        for frame in fragment_payload(payload, self.max_frame_size):
            task = loop.create_task(self.transport.send(frame))
            self._tasks.append(task)  # 持有引用，避免任务被垃圾回收

    def _result_tlv(self, code: int = ResultCode.OK) -> TLV:
        return TLV(TAG_RESULT, encode_int(int(code), 4))

    # ------------------------------------------------------------------
    def _handle_link_params(self, packet: Packet) -> None:
        resp = Packet(
            service_id=1,
            command_id=1,
            command=Command(
                [
                    TLV(1, encode_int(2, 2)),  # protocol version = LPv2
                    TLV(2, encode_int(self.max_frame_size, 2)),  # max frame size
                    TLV(3, encode_int(self.max_frame_size * 4, 2)),  # max link size
                    TLV(4, encode_int(20, 2)),  # connection interval (ms)
                    TLV(5, encode_int(int(self.auth_version), 2) + self.server_nonce),
                ]
            ),
        )
        self._send(resp, encrypted=False)

    def _handle_auth(self, packet: Packet) -> None:
        challenge = packet.command.get(1).value
        nonce_value = packet.command.get(2).value
        auth_version = AuthVersion(decode_int(nonce_value[:2]))
        client_nonce = nonce_value[2:]
        expected = digest_challenge(auth_version, client_nonce, self.server_nonce)
        if auth_version != self.auth_version or len(client_nonce) != 16 or challenge != expected:
            logger.warning("MockWatch: 认证挑战校验失败")
            self._send(Packet(1, 19, Command([self._result_tlv(ResultCode.FAILURE)])), encrypted=False)
            return
        answer = digest_response(auth_version, client_nonce, self.server_nonce)
        self._send(Packet(1, 19, Command([TLV(1, answer)])), encrypted=False)

    def _handle_bond_params(self, packet: Packet) -> None:
        resp = Packet(
            service_id=1,
            command_id=15,
            command=Command(
                [
                    TLV(1, encode_int(self.bond_status, 1)),
                    TLV(2, encode_int(0, 1)),  # status info
                    TLV(4, b"\x02"),  # bt version
                    TLV(5, encode_int(self.max_frame_size, 2)),
                    TLV(9, encode_int(self._encryption_counter, 4)),
                ]
            ),
        )
        self._send(resp, encrypted=False)

    def _handle_bond(self, packet: Packet) -> None:
        # 实际设备会解密/校验绑定密钥；Mock 简化为记录并返回成功
        self._send(Packet(1, 14, Command([TLV(2, b"\x01")])), encrypted=False)

    def _handle_supported_services(self, packet: Packet) -> None:
        resp = Packet(1, 2, Command([TLV(2, bytes(self.supported_services)), self._result_tlv()]))
        self._send(resp, encrypted=True)

    def _handle_supported_commands(self, packet: Packet) -> None:
        # 响应嵌套 0x81：对请求中的每个 (service, commands) 返回全 1 标志列表
        nested = packet.command.get(0x81)
        inner = Command()
        current_service: int | None = None
        for tlv in nested.nested():
            if tlv.tag == 2:
                current_service = tlv.value[0]
                inner.append(TLV(2, bytes([current_service])))
            elif tlv.tag == 3:
                inner.append(TLV(4, b"\x01" * len(tlv.value)))
        resp = Packet(1, 3, Command([TLV(0x81, inner.encode()), self._result_tlv()]))
        self._send(resp, encrypted=True)

    def _handle_set_date_format(self, packet: Packet) -> None:
        nested = packet.command.get(129)
        for tlv in nested.nested():
            if tlv.tag == 2:
                self.date_format = tlv.value[0]
            elif tlv.tag == 3:
                self.time_format = tlv.value[0]
        self._send(Packet(1, 4, Command([self._result_tlv()])), encrypted=True)

    def _handle_set_time(self, packet: Packet) -> None:
        ts = decode_int(packet.command.get(1).value)
        self.device_time = datetime.fromtimestamp(ts, tz=timezone.utc)
        resp = Packet(
            1,
            5,
            Command([TLV(1, encode_int(ts, 4)), self._result_tlv()]),
        )
        self._send(resp, encrypted=True)

    def _handle_product_info(self, packet: Packet) -> None:
        resp = Packet(
            1,
            7,
            Command(
                [
                    TLV(2, encode_int(10, 2)),  # product type
                    TLV(3, b"mock-hardware-1.0"),
                    TLV(7, b"2.1.0"),  # software version
                    TLV(9, b"SN0123456789"),  # serial
                    TLV(10, b" Watch GT 2 Mock "),  # product model（带空格，测试 strip）
                    TLV(17, b"Watch GT 2 (Mock)"),  # device name
                    TLV(20, encode_int(0x4F43, 2)),  # region code
                    self._result_tlv(),
                ]
            ),
        )
        self._send(resp, encrypted=True)

    def _handle_battery(self, packet: Packet) -> None:
        resp = Packet(
            1,
            8,
            Command([TLV(1, bytes([self.battery_level])), self._result_tlv()]),
        )
        self._send(resp, encrypted=True)

    # ------------------------------------------------------------------
    # Weather 服务（service 15）行为：能力协商 + 推送命令（离线）
    # ------------------------------------------------------------------
    def _handle_weather_start(self, packet: Packet) -> None:
        # 成功码 0x000186A0 = 100000
        self._send(Packet(15, 9, Command([TLV(0x7F, encode_int(100000, 4))])), encrypted=True)

    def _handle_weather_unit(self, packet: Packet) -> None:
        self._send(Packet(15, 5, Command([self._result_tlv()])), encrypted=True)

    def _handle_weather_support(self, packet: Packet) -> None:
        # 全支持位图（bit0..7）
        bitmap = 0xFF
        self._send(Packet(15, 2, Command([TLV(1, bytes([bitmap])), self._result_tlv()])), encrypted=True)

    def _handle_weather_extended(self, packet: Packet) -> None:
        # bit0 时间 / bit1 数据源 / bit2 天气图标
        self._send(Packet(15, 6, Command([TLV(1, encode_int(0x07, 2)), self._result_tlv()])), encrypted=True)

    def _handle_weather_sunmoon(self, packet: Packet) -> None:
        # bit0 日出日落 / bit1 月相
        self._send(Packet(15, 10, Command([TLV(1, encode_int(0x03, 4)), self._result_tlv()])), encrypted=True)

    def _handle_weather_current(self, packet: Packet) -> None:
        self._send(Packet(15, 1, Command([self._result_tlv()])), encrypted=True)

    def _handle_weather_forecast(self, packet: Packet) -> None:
        self._send(Packet(15, 8, Command([self._result_tlv()])), encrypted=True)

    def _handle_weather_device(self, packet: Packet) -> None:
        self._send(Packet(15, 4, Command([self._result_tlv()])), encrypted=False)
