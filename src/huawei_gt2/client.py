"""LPv2 客户端：请求/响应关联、命令排队、加密收发与握手（认证/绑定）。

设计要点：
- 传输层只依赖 BaseTransport（bleak 实现或 MockTransport）；
- 收包走 FrameParser 流式重组（支持分片与粘包），按 (service_id, command_id)
  关联挂起的 Future；无关联的包交给 notification_handler（异步通知）；
- 命令排队：同一时刻最多一个未完成事务（asyncio.Lock），后续请求自动排队；
- 握手流程（normal mode）：1/1 链路参数 -> 1/19 认证 -> 1/15 绑定参数 ->
  1/14 绑定（可选）。认证/绑定逻辑按 wiki 与 Gadgetbridge 实现，
  【待真机验证】。

协议出处：
- https://github.com/zyv/huawei-lpv2/wiki/Communication-Protocol
- https://github.com/zyv/huawei-lpv2/blob/master/band_lpv2.py（MIT）
- Gadgetbridge service/devices/huawei/（AGPL-3.0，仅阅读理解协议事实）
"""

from __future__ import annotations

import asyncio
import hmac
import logging
from collections.abc import Callable
from dataclasses import dataclass
from enum import Enum, auto

from .crypto import (
    AuthVersion,
    decrypt_payload,
    digest_challenge,
    digest_response,
    encrypt_payload,
    generate_nonce,
    next_iv,
)
from .frames import (
    DEFAULT_MAX_FRAME_SIZE,
    FrameError,
    FrameParser,
    Packet,
    fragment_payload,
)
from .services import (
    TAG_CIPHER_TEXT,
    TAG_ENCRYPTION,
    TAG_INIT_VECTOR,
    TAG_RESULT,
    CommandError,
    ResultCode,
)
from .services import device_config as dc
from .tlv import TLV, Command, decode_int

logger = logging.getLogger(__name__)


class ClientError(Exception):
    """客户端协议错误基类。"""


class HandshakeError(ClientError):
    """握手失败。"""


class AuthError(HandshakeError):
    """认证挑战-响应校验失败。"""


class ClientState(Enum):
    DISCONNECTED = auto()
    CONNECTED = auto()  # GATT 已连接，尚未握手
    HANDSHAKING = auto()
    READY = auto()  # 握手完成，可发加密命令


@dataclass
class ClientConfig:
    """客户端配置。"""

    # 连接密钥（16 字节）。官方 App 由 17 位华为账号 ID 派生；Gadgetbridge 则在
    # 首次连接时随机生成并保存。为 None 时握手阶段自动随机生成（仅适合
    # 首次绑定流程）。[真机验证]
    key: bytes | None = None
    # 本机（客户端）蓝牙 MAC，用于 1/15 的 serial 与 MAC 字段
    client_mac: str = "AA:BB:CC:DD:EE:FF"
    # 手表 MAC（用于 1/14 绑定密钥派生）
    device_mac: str = "00:00:00:00:00:00"
    # 单帧上限（分片阈值）；握手后会与设备返回的 max_frame_size 取小
    max_frame_size: int = DEFAULT_MAX_FRAME_SIZE
    # 请求超时（秒）
    request_timeout: float = 30.0
    # 加密算法：GT2 依设备而定，默认 CBC+PKCS7 [真机验证]
    use_gcm: bool = False
    # 1/15 返回已绑定状态时是否仍然发送 1/14
    force_bond: bool = False
    # BR/EDR 设备（如 GT 2）的 LPv2 不做 1/15/1/14 绑定（绑定在蓝牙链路层已由 OS 完成），
    # 认证后直接进入 READY；BLE/AW 设备需要保持 False。
    skip_bond: bool = False
    # BR/EDR 模式下随机连接密钥从不下发给表，应用层命令以明文发送（链路层已由蓝牙配对加密）。
    skip_encryption: bool = False


@dataclass
class _Pending:
    future: asyncio.Future
    desc: str


class Gt2Client:
    """华为 Watch GT 2 的 LPv2 异步客户端。"""

    def __init__(self, transport, config: ClientConfig | None = None) -> None:  # noqa: ANN001 — BaseTransport
        from .transport import BaseTransport  # noqa: PLC0415 — 仅用于类型检查

        if not isinstance(transport, BaseTransport):
            raise TypeError("transport 必须是 BaseTransport 的实例")
        self.transport = transport
        self.config = config or ClientConfig()
        self.state = ClientState.DISCONNECTED

        self.link_params: dc.LinkParams | None = None
        self.bond_params: dc.BondParams | None = None
        self.auth_version: AuthVersion | None = None
        self.server_nonce: bytes | None = None
        self.client_nonce: bytes = b""
        self.key: bytes | None = self.config.key
        self._encryption_counter = 0

        # 异步通知回调（如 1/27 电量变化推送）：Packet -> None
        self.notification_handler: Callable[[Packet], None] | None = None

        self._pending: dict[tuple[int, int], _Pending] = {}
        self._send_lock = asyncio.Lock()
        self._frame_parser = FrameParser(self._on_body)

    # ------------------------------------------------------------------
    # 连接生命周期
    # ------------------------------------------------------------------
    @property
    def client_serial(self) -> str:
        """客户端序列号（模拟 android.os.Build.SERIAL：MAC 去冒号取后 6 位）。"""
        return self.config.client_mac.replace(":", "")[-6:]

    async def connect(self) -> None:
        await self.transport.connect()
        self.transport.data_handler = self._on_transport_data
        self.state = ClientState.CONNECTED
        logger.info("传输层已连接")

    async def disconnect(self) -> None:
        for pending in self._pending.values():
            if not pending.future.done():
                pending.future.cancel()
        self._pending.clear()
        await self.transport.disconnect()
        self.state = ClientState.DISCONNECTED

    # ------------------------------------------------------------------
    # 收包路径
    # ------------------------------------------------------------------
    def _on_transport_data(self, data: bytes) -> None:
        """传输层数据回调：喂给流式帧解析器。"""
        try:
            self._frame_parser.feed(data)
        except FrameError as exc:
            # TODO: 帧错误后的重同步策略（丢弃缓冲区并继续）待真机验证
            logger.error("帧解析错误: %s", exc)
            self._frame_parser = FrameParser(self._on_body)

    def _on_body(self, body: bytes) -> None:
        """一个完整包体到达（已重组分片）。"""
        packet = Packet.from_payload(body)
        packet = self._maybe_decrypt(packet)
        key = (packet.service_id, packet.command_id)
        pending = self._pending.pop(key, None)
        if pending is not None and not pending.future.done():
            pending.future.set_result(packet)
        elif self.notification_handler is not None:
            try:
                self.notification_handler(packet)
            except Exception:  # noqa: BLE001 — 回调异常不影响主流程
                logger.exception("通知回调异常")
        else:
            logger.debug("未关联的包（无挂起请求也无通知回调）: %s", packet)

    def _maybe_decrypt(self, packet: Packet) -> Packet:
        """若响应含密文 TLV，则用包内 IV 解密并还原明文命令。"""
        cipher_tlv = packet.command.find(TAG_CIPHER_TEXT)
        if cipher_tlv is None:
            return packet
        if self.key is None:
            raise ClientError("收到加密响应但没有配置密钥")
        iv_tlv = packet.command.find(TAG_INIT_VECTOR)
        if iv_tlv is None:
            raise ClientError("加密响应缺少 IV (tag 125)")
        # 加密标志 tag 124 已知值 0x01；GCM 依设备配置
        plain = decrypt_payload(cipher_tlv.value, self.key, iv_tlv.value, self.config.use_gcm)
        return Packet(service_id=packet.service_id, command_id=packet.command_id, command=Command.from_bytes(plain))

    @staticmethod
    def _check_result(packet: Packet) -> None:
        result_tlv = packet.command.find(TAG_RESULT)
        if result_tlv is not None:
            result = decode_int(result_tlv.value)
            if result != ResultCode.OK:
                raise CommandError(result, packet.service_id, packet.command_id)

    # ------------------------------------------------------------------
    # 请求/响应（含排队）
    # ------------------------------------------------------------------
    async def request(
        self,
        packet: Packet,
        encrypted: bool | None = None,
        timeout: float | None = None,
    ) -> Packet:
        """发送请求并等待同 (service_id, command_id) 的响应。

        encrypted 为 None 时取命令定义的默认值。同一时刻仅允许一个未完成
        事务，其余请求在此排队（asyncio.Lock）。
        """
        if self.state == ClientState.DISCONNECTED:
            raise ClientError("未连接")
        if encrypted is None:
            encrypted = getattr(packet, "_encrypted_default", False)
        if self.config.skip_encryption:
            # BR/EDR 模式：链路层已加密，LPv2 应用层命令一律明文发送。
            encrypted = False

        timeout = timeout if timeout is not None else self.config.request_timeout
        key = (packet.service_id, packet.command_id)
        loop = asyncio.get_running_loop()

        async with self._send_lock:
            future: asyncio.Future = loop.create_future()
            self._pending[key] = _Pending(future=future, desc=f"{packet.service_id}/{packet.command_id}")
            try:
                for frame in self._encode_frames(packet, encrypted):
                    await self.transport.send(frame)
                result = await asyncio.wait_for(future, timeout)
            except asyncio.TimeoutError:
                self._pending.pop(key, None)
                raise
            except Exception:
                self._pending.pop(key, None)
                raise
            self._check_result(result)
            return result

    def _encode_frames(self, packet: Packet, encrypted: bool) -> list[bytes]:
        """构造帧列表：按需加密命令 TLV，并按 max_frame_size 分片。"""
        command = packet.command
        if encrypted:
            if self.key is None:
                raise ClientError("命令需要加密但未配置密钥")
            self._encryption_counter, iv = next_iv(self._encryption_counter)
            cipher = encrypt_payload(command.encode(), self.key, iv, self.config.use_gcm)
            command = Command(
                [
                    TLV(TAG_ENCRYPTION, b"\x01"),
                    TLV(TAG_INIT_VECTOR, iv),
                    TLV(TAG_CIPHER_TEXT, cipher),
                ]
            )
        payload = bytes([packet.service_id, packet.command_id]) + command.encode()
        return fragment_payload(payload, self.config.max_frame_size)

    # ------------------------------------------------------------------
    # 握手（1/1 -> 1/19 -> 1/15 -> 1/14）
    # ------------------------------------------------------------------
    async def handshake(self) -> None:
        """normal mode 握手。【待真机验证】"""
        if self.state == ClientState.DISCONNECTED:
            raise ClientError("请先 connect()")

        self.state = ClientState.HANDSHAKING

        # ---- 1/1 链路参数 ----
        link = await self.request(dc.LinkParamsCmd.build_request())
        self.link_params = dc.LinkParamsCmd.parse_response(link)
        if self.link_params.protocol_version != 2:
            raise HandshakeError(f"协议版本异常: {self.link_params.protocol_version}（期望 2）")
        self.auth_version = self.link_params.auth_version
        self.server_nonce = self.link_params.server_nonce
        self.client_nonce = generate_nonce()
        if self.key is None:
            # 未提供密钥时随机生成（Gadgetbridge 首连行为）；官方 App 由华为账号 ID 派生
            self.key = generate_nonce()
            logger.warning("未配置密钥，已随机生成（仅首次绑定流程可用）")
        logger.info(
            "链路参数: 协议 v%d, max_frame=%d, max_link=%d, 间隔 %dms, 认证版本 v%d",
            self.link_params.protocol_version,
            self.link_params.max_frame_size,
            self.link_params.max_link_size,
            self.link_params.connection_interval_ms,
            int(self.auth_version),
        )

        # ---- 1/19 认证（挑战-响应）----
        challenge = digest_challenge(self.auth_version, self.client_nonce, self.server_nonce)
        auth_resp = await self.request(
            dc.AuthCmd.build_request(self.auth_version, challenge, self.client_nonce)
        )
        answer = dc.AuthCmd.parse_response(auth_resp)
        expected = digest_response(self.auth_version, self.client_nonce, self.server_nonce)
        if not hmac.compare_digest(bytes(answer), expected):
            raise AuthError("认证响应摘要不匹配（密钥/账号 ID 错误或设备不支持该认证版本）")
        logger.info("认证通过（auth v%d）", int(self.auth_version))

        # BR/EDR 设备（GT 2 等）在 LPv2 层不做 1/15/1/14 绑定：绑定已由蓝牙链路层完成。
        if self.config.skip_bond:
            logger.info("BR/EDR 模式：跳过 1/15 绑定参数与 1/14 绑定，直接进入 READY")
            self.state = ClientState.READY
            logger.info("握手完成，进入 READY")
            return

        # ---- 1/15 绑定参数 ----
        bond = await self.request(dc.BondParamsCmd.build_request(self.client_serial, self.config.client_mac))
        self.bond_params = dc.BondParamsCmd.parse_response(bond)
        if self.bond_params.max_frame_size:
            self.config.max_frame_size = min(self.config.max_frame_size, self.bond_params.max_frame_size)
        self._encryption_counter = self.bond_params.encryption_counter
        logger.info(
            "绑定参数: status=%d, info=%d, bt_version=%d, max_frame=%d, counter=%d",
            self.bond_params.bond_status,
            self.bond_params.bond_status_info,
            self.bond_params.bt_version,
            self.bond_params.max_frame_size,
            self.bond_params.encryption_counter,
        )
        # 已绑定状态值依设备而定（此处按 1 = 已绑定处理）。[真机验证]
        if self.config.force_bond or self.bond_params.bond_status != 1:
            iv = generate_nonce()
            bond_resp = await self.request(
                dc.BondCmd.build_request(
                    self.auth_version, self.client_serial, self.config.device_mac, self.key, iv
                )
            )
            status = dc.BondCmd.parse_response(bond_resp)
            if status != 1:
                raise HandshakeError(f"绑定失败: status={status}")
            logger.info("绑定完成")
        else:
            logger.info("设备报告已绑定，跳过 1/14")

        self.state = ClientState.READY
        logger.info("握手完成，进入 READY")

    # ------------------------------------------------------------------
    # 高层命令（DeviceConfig）
    # ------------------------------------------------------------------
    async def set_time(self, moment=None) -> int | None:  # noqa: ANN001 — datetime
        """1/5 同步时间，返回设备回显的时间戳（若有）。"""
        resp = await self.request(dc.SetTimeCmd.build_request(moment), encrypted=dc.SetTimeCmd.encrypted)
        return dc.SetTimeCmd.parse_response(resp)

    async def set_date_format(self, date_format: dc.DateFormat, time_format: dc.TimeFormat) -> None:
        """1/4 设置日期/时间制式。"""
        await self.request(dc.SetDateFormatCmd.build_request(date_format, time_format), encrypted=True)

    async def get_battery_level(self) -> int:
        """1/8 查询电量百分比。"""
        resp = await self.request(dc.BatteryLevelCmd.build_request(), encrypted=True)
        return dc.BatteryLevelCmd.parse_response(resp)

    async def get_product_info(self) -> dc.ProductInfo:
        """1/7 查询产品信息。"""
        resp = await self.request(dc.ProductInfoCmd.build_request(), encrypted=True)
        return dc.ProductInfoCmd.parse_response(resp)

    async def get_supported_services(self, client_services: list[int] | None = None) -> list[int]:
        """1/2 查询设备支持的服务 ID 列表。"""
        resp = await self.request(dc.SupportedServicesCmd.build_request(client_services), encrypted=True)
        return dc.SupportedServicesCmd.parse_response(resp)

    async def get_supported_commands(
        self, commands_per_service: dict[int, list[int]] | None = None
    ) -> dict[int, list[int]]:
        """1/3 查询设备支持的命令（候选表映射）。"""
        candidates = commands_per_service or {1: [4, 7, 8]}
        resp = await self.request(dc.SupportedCommandsCmd.build_request(candidates), encrypted=True)
        return dc.SupportedCommandsCmd.parse_response(resp, candidates)

    # ------------------------------------------------------------------
    # 天气推送（service 15）
    # ------------------------------------------------------------------
    async def push_weather(self, spec, settings=None) -> dict:  # noqa: ANN001 — WeatherSpec
        """向手表推送天气：能力协商 → 启动 → 单位 → 当前天气 → 预报。

        流程对齐 Gadgetbridge HuaweiWeatherManager.sendWeather：
        15/9 启动 → 15/5 单位 → 15/2 基础能力 → 15/6 扩展能力 → 15/10 日月能力
        → 15/1 当前天气 → 15/8 预报（失败不阻断，当前天气已推送）。

        BR/EDR 模式下 client 会自动强制明文（skip_encryption），天气命令的 encrypted 标志被忽略。
        返回各步骤结果 dict（settings / start_code / current / forecast）。
        """
        from .services import weather as w  # noqa: PLC0415

        if settings is None:
            settings = w.WeatherSettings()
        result: dict = {"settings": settings}

        # 15/9 启动天气链
        start = await self.request(w.WeatherStartCmd.build_request())
        result["start_code"] = w.WeatherStartCmd.parse_response(start)
        if not w.WeatherStartCmd.is_success(result["start_code"]):
            logger.warning("WeatherStart 返回非成功码: %s", result["start_code"])

        # 15/5 温度单位（摄氏）
        await self.request(w.WeatherUnitCmd.build_request(w.TemperatureFormat.CELSIUS))

        # 15/2 基础能力 → 用设备回复覆盖 settings
        try:
            support = await self.request(w.WeatherSupportCmd.build_request())
            base = w.WeatherSupportCmd.parse_response(support)
            for field in (
                "weather_supported", "wind_supported", "pm25_supported", "temperature_supported",
                "location_name_supported", "current_temperature_supported", "unit_supported",
                "air_quality_index_supported",
            ):
                setattr(settings, field, getattr(base, field))
            result["support"] = base
        except CommandError as exc:
            logger.warning("15/2 能力查询失败（忽略）: %s", exc)

        # 15/6 扩展能力
        try:
            ext = await self.request(w.WeatherExtendedSupportCmd.build_request())
            ext_set = w.WeatherExtendedSupportCmd.parse_response(ext)
            settings.time_supported = ext_set.time_supported
            settings.source_supported = ext_set.source_supported
            settings.weather_icon_supported = ext_set.weather_icon_supported
            result["extended_support"] = ext_set
        except CommandError as exc:
            logger.warning("15/6 扩展能力查询失败（忽略）: %s", exc)

        # 15/10 日月能力
        try:
            sun = await self.request(w.WeatherSunMoonSupportCmd.build_request())
            sun_set = w.WeatherSunMoonSupportCmd.parse_response(sun)
            settings.sun_rise_set_supported = sun_set.sun_rise_set_supported
            settings.moon_phase_supported = sun_set.moon_phase_supported
            result["sun_moon_support"] = sun_set
        except CommandError as exc:
            logger.warning("15/10 日月能力查询失败（忽略）: %s", exc)

        # 15/1 当前天气
        current = await self.request(w.CurrentWeatherCmd.build_request(spec, settings))
        result["current"] = w.CurrentWeatherCmd.parse_response(current)

        # 15/8 逐小时 + 每日预报（失败不阻断：当前天气已推送）
        try:
            forecast = await self.request(w.WeatherForecastCmd.build_request(spec.hourly, spec.daily, settings))
            hourly, daily = w.WeatherForecastCmd.parse_response(forecast)
            result["forecast"] = {"hourly": hourly, "daily": daily}
            logger.info(
                "天气已推送：%s，逐小时 %d 条，每日 %d 条",
                spec.location or spec.source,
                len(hourly),
                len(daily),
            )
        except CommandError as exc:
            result["forecast_error"] = str(exc)
            logger.warning("15/8 预报推送失败（当前天气已推送）: %s", exc)
        return result

    # ------------------------------------------------------------------
    # 健康数据同步（service 7 / 23）
    # ------------------------------------------------------------------
    async def sync_fitness(self) -> dict:
        """拉取今日汇总 + 用户信息 + 健康开关，返回结构化 dict（不落库，由调用方处理）。

        各命令独立容错：7/21 GetUserInfo 在 GT 2 上返回 100003（权限拒绝），
        失败不阻断其余命令。
        """
        from .services import fitness as fit  # noqa: PLC0415

        user = None
        try:
            user = fit.GetUserInfoCmd.parse_response(await self.request(fit.GetUserInfoCmd.build_request()))
        except CommandError as exc:
            logger.warning("7/21 用户信息读取失败（权限受限，忽略）: %s", exc)

        totals = fit.GetTodayTotalsCmd.parse_response(
            await self.request(fit.GetTodayTotalsCmd.build_request(), encrypted=fit.GetTodayTotalsCmd.encrypted)
        )
        tru_sleep = fit.TruSleepCmd.parse_response(
            await self.request(fit.TruSleepCmd.build_request(True), encrypted=True)
        )
        hr_monitor = fit.HeartRateMonitorCmd.parse_response(
            await self.request(fit.HeartRateMonitorCmd.build_request(True), encrypted=True)
        )
        logger.info(
            "健康数据已拉取：步数=%s 卡路里=%s 距离=%s",
            totals.total_steps,
            totals.total_calories,
            totals.total_distance,
        )
        return {"user": user, "today": totals, "tru_sleep": tru_sleep, "hr_monitor": hr_monitor}

    async def sync_workouts(self) -> dict:
        """运动记录框架：23/7 计数 + 23/8 汇总（明细 23/10 与文件传输待实现）。"""
        from .services import workout as wo  # noqa: PLC0415

        count = wo.WorkoutCountCmd.parse_response(
            await self.request(wo.WorkoutCountCmd.build_request(), encrypted=True)
        )
        totals = [
            wo.WorkoutTotalsCmd.parse_response(
                await self.request(wo.WorkoutTotalsCmd.build_request(item.number), encrypted=True)
            )
            for item in count.items
        ]
        return {"count": count, "totals": totals}
