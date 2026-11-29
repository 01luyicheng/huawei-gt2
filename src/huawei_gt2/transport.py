"""BLE 传输层：bleak 适配与测试用 Mock 传输。

华为私有 GATT 服务/特征 UUID（出处见 PROTOCOL_NOTES.md，此处为协议事实）：
- 服务   0xFE86：Gadgetbridge HuaweiConstants.UUID_SERVICE_HUAWEI_SERVICE
  https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/HuaweiConstants.java
- 写特征 0xFE01：同上 UUID_CHARACTERISTIC_HUAWEI_WRITE；与 huawei-lpv2
  huawei/protocol.py 的 GATT_WRITE 一致（MIT）。
- 读特征 0xFE02：同上 UUID_CHARACTERISTIC_HUAWEI_READ；与 huawei-lpv2
  GATT_READ 一致。
- Honor 备用服务 0x{c5f0ad48-...} 与其读写特征亦一并提供（仅 newer Honor 设备），
  连接时自动探测，找不到则回退到「在所有服务里扫描 0xFE01/0xFE02 特征」的
  自动发现逻辑。[真机验证]

注意：本模块的 BleakTransport 涉及真实蓝牙路径，当前阶段仅编写未实测；
所有单元测试走 MockTransport。
"""

from __future__ import annotations

import asyncio
import logging
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass, field

from .frames import DEFAULT_MAX_FRAME_SIZE

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# GATT UUID 常量
# ---------------------------------------------------------------------------
UUID_HUAWEI_SERVICE = "0000fe86-0000-1000-8000-00805f9b34fb"
UUID_HUAWEI_WRITE = "0000fe01-0000-1000-8000-00805f9b34fb"
UUID_HUAWEI_READ = "0000fe02-0000-1000-8000-00805f9b34fb"

UUID_HONOR_SERVICE = "c5f0ad48-cc27-48fd-9f67-8dc8e8f4a9cb"
UUID_HONOR_WRITE = "2a5fc8bd-3de4-43cb-9449-354bcdeccc70"
UUID_HONOR_READ = "a563d757-b216-48bc-8a0f-e8dde1f916aa"

# 数据回调：收到一帧 notify 数据
DataHandler = Callable[[bytes], None]
DisconnectHandler = Callable[[], None]


class TransportError(Exception):
    """传输层错误基类。"""


class CharacteristicNotFoundError(TransportError):
    """未找到华为私有 GATT 服务/特征。"""


@dataclass
class DeviceInfo:
    """扫描发现的设备信息。"""

    name: str | None
    address: str
    rssi: int | None = None
    service_uuids: frozenset[str] = field(default_factory=frozenset)


class BaseTransport(ABC):
    """传输层抽象：client.py 只依赖此接口，便于测试与替换。"""

    def __init__(self) -> None:
        self.data_handler: DataHandler | None = None
        self.disconnect_handler: DisconnectHandler | None = None

    @abstractmethod
    async def connect(self) -> None: ...

    @abstractmethod
    async def disconnect(self) -> None: ...

    @abstractmethod
    async def send(self, data: bytes) -> None: ...

    @property
    @abstractmethod
    def is_connected(self) -> bool: ...

    @property
    @abstractmethod
    def mtu(self) -> int | None:
        """协商后的 ATT MTU；未知时返回 None。"""

    def _deliver(self, data: bytes) -> None:
        if self.data_handler is not None:
            self.data_handler(data)


# ---------------------------------------------------------------------------
# Mock 传输（测试与 --mock 演示模式）
# ---------------------------------------------------------------------------
class MockTransport(BaseTransport):
    """内存回环传输：与 peer（另一端 MockTransport）直接互传字节。

    send() -> peer._deliver(data)，peer.send() -> self._deliver(data)。
    """

    def __init__(self, name: str = "mock", mtu: int = DEFAULT_MAX_FRAME_SIZE, latency: float = 0.0) -> None:
        super().__init__()
        self.name = name
        self._mtu = mtu
        self._peer: MockTransport | None = None
        self._connected = False
        self.latency = latency  # 模拟延迟（秒），用于触发超时场景
        self.sent_log: list[bytes] = []  # 记录发送过的帧，便于测试断言

    def pair(self, peer: MockTransport) -> None:
        self._peer = peer
        peer._peer = self

    async def connect(self) -> None:
        self._connected = True
        if self._peer is not None:
            self._peer._connected = True

    async def disconnect(self) -> None:
        self._connected = False
        if self._peer is not None:
            self._peer._connected = False
        if self.disconnect_handler is not None:
            self.disconnect_handler()

    async def send(self, data: bytes) -> None:
        if not self._connected:
            raise TransportError("MockTransport 未连接")
        self.sent_log.append(data)
        if self._peer is None:
            raise TransportError("MockTransport 未配对 peer")
        if self.latency:
            await asyncio.sleep(self.latency)
        self._peer._deliver(data)

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def mtu(self) -> int | None:
        return self._mtu


def create_mock_pair(
    mtu: int = DEFAULT_MAX_FRAME_SIZE,
) -> tuple[MockTransport, MockTransport]:
    """创建一对已配对的 MockTransport（client 端, 设备端）。"""
    client_end = MockTransport("client", mtu=mtu)
    device_end = MockTransport("device", mtu=mtu)
    client_end.pair(device_end)
    return client_end, device_end


# ---------------------------------------------------------------------------
# bleak 传输（真实蓝牙路径；当前未实测，标注 [真机验证]）
# ---------------------------------------------------------------------------
class BleakTransport(BaseTransport):
    """基于 bleak 的 BLE 传输。

    - identifier 支持蓝牙地址（Linux 下为 MAC）或设备名（先扫描解析）；
    - 连接后自动发现华为私有服务与读写特征（带自动发现回退）；
    - 订阅 notify 特征并把数据交给 data_handler；
    - 断线后可自动重连（auto_reconnect=True，指数退避）。
    """

    def __init__(
        self,
        identifier: str,
        connect_timeout: float = 10.0,
        write_response: bool = False,
        auto_reconnect: bool = True,
        reconnect_retries: int = 3,
        max_frame_size: int = DEFAULT_MAX_FRAME_SIZE,
    ) -> None:
        super().__init__()
        # 局部导入：保持模块可在未安装蓝牙后端的环境下被导入测试
        from bleak import BleakClient  # noqa: PLC0415

        self._bleak_cls = BleakClient
        self.identifier = identifier
        self.connect_timeout = connect_timeout
        self.write_response = write_response
        self.auto_reconnect = auto_reconnect
        self.reconnect_retries = reconnect_retries
        self.max_frame_size = max_frame_size
        self._client = None
        self._write_uuid: str | None = None
        self._notify_uuid: str | None = None
        self._mtu: int | None = None
        self._reconnecting = False

    # -- 连接管理 -----------------------------------------------------------
    async def connect(self) -> None:
        address = await self._resolve_address(self.identifier)
        self._client = self._bleak_cls(address, timeout=self.connect_timeout)
        await self._client.connect()
        self._client.disconnected_callback = self._on_bleak_disconnect
        self._discover_characteristics()
        await self._client.start_notify(self._notify_uuid, self._on_notify)
        self._mtu = getattr(self._client, "mtu_size", None)
        logger.info("已连接 %s：写特征 %s，读特征 %s，MTU=%s", address, self._write_uuid, self._notify_uuid, self._mtu)

    async def disconnect(self) -> None:
        if self._client is not None and self._client.is_connected:
            try:
                await self._client.stop_notify(self._notify_uuid)
            except Exception:  # noqa: BLE001 — 断开时尽力而为
                pass
            await self._client.disconnect()
        self._client = None

    def _on_bleak_disconnect(self, client) -> None:  # noqa: ANN001 — bleak 回调签名
        logger.warning("BLE 连接断开")
        if self.disconnect_handler is not None:
            self.disconnect_handler()
        if self.auto_reconnect and not self._reconnecting:
            self._reconnecting = True
            asyncio.get_running_loop().create_task(self._reconnect())

    async def _reconnect(self) -> None:
        for attempt in range(1, self.reconnect_retries + 1):
            delay = min(2 ** attempt, 10)
            logger.info("第 %d 次重连（%ds 后）...", attempt, delay)
            await asyncio.sleep(delay)
            try:
                await self.connect()
                self._reconnecting = False
                return
            except Exception as exc:  # noqa: BLE001
                logger.warning("重连失败: %s", exc)
        self._reconnecting = False
        logger.error("重连放弃（共 %d 次）", self.reconnect_retries)

    # -- 地址解析 -----------------------------------------------------------
    async def _resolve_address(self, identifier: str) -> str:
        """Linux/Windows 下 bleak 接受 MAC 地址；设备名则先扫描解析。"""
        import platform  # noqa: PLC0415

        from bleak import BleakScanner  # noqa: PLC0415

        looks_like_mac = len(identifier) == 17 and identifier.count(":") == 5
        if platform.system() != "Darwin" and looks_like_mac:
            return identifier
        devices = await BleakScanner.discover(timeout=5.0)
        for d in devices:
            if d.name == identifier:
                return d.address
        raise TransportError(f"未找到名为 {identifier!r} 的设备")

    # -- 服务/特征发现 ------------------------------------------------------
    def _discover_characteristics(self) -> None:
        """优先匹配已知 UUID，否则在全部服务中扫描 0xFE01/0xFE02 特征（回退）。"""
        assert self._client is not None
        services = {s.uuid: s for s in self._client.services}
        candidates = [
            (UUID_HUAWEI_SERVICE, UUID_HUAWEI_WRITE, UUID_HUAWEI_READ),
            (UUID_HONOR_SERVICE, UUID_HONOR_WRITE, UUID_HONOR_READ),
        ]
        for service_uuid, write_uuid, notify_uuid in candidates:
            if service_uuid in services:
                self._write_uuid, self._notify_uuid = write_uuid, notify_uuid
                return
        # 回退：不依赖服务 UUID，直接找 16-bit UUID 为 0xFE01/0xFE02 的特征
        for service in services.values():
            for char in service.characteristics:
                if char.uuid == UUID_HUAWEI_WRITE:
                    self._write_uuid = char.uuid
                elif char.uuid == UUID_HUAWEI_READ:
                    self._notify_uuid = char.uuid
        if self._write_uuid and self._notify_uuid:
            logger.info("通过自动发现回退找到特征（TODO 待真机验证）")
            return
        raise CharacteristicNotFoundError(
            "未找到华为私有 GATT 特征（0xFE01 写 / 0xFE02 读）；"
            "已尝试已知服务 UUID 与全服务扫描"
        )

    # -- 数据收发 -----------------------------------------------------------
    def _on_notify(self, sender, data: bytearray) -> None:  # noqa: ANN001 — bleak 回调签名
        self._deliver(bytes(data))

    async def send(self, data: bytes) -> None:
        if self._client is None or not self._client.is_connected:
            raise TransportError("BLE 未连接")
        await self._client.write_gatt_char(self._write_uuid, data, response=self.write_response)

    @property
    def is_connected(self) -> bool:
        return self._client is not None and self._client.is_connected

    @property
    def mtu(self) -> int | None:
        return self._mtu


async def scan_devices(timeout: float = 5.0, name_filter: str | None = None) -> list[DeviceInfo]:
    """扫描附近的华为手表（真实蓝牙路径，仅 CLI scan 使用）。"""
    from bleak import BleakScanner  # noqa: PLC0415

    devices = await BleakScanner.discover(timeout=timeout, return_adv=True)
    result: list[DeviceInfo] = []
    for ble_device, adv in devices.values():
        uuids = frozenset(str(u).lower() for u in adv.service_uuids)
        interesting = UUID_HUAWEI_SERVICE in uuids or UUID_HONOR_SERVICE in uuids
        name_match = name_filter is not None and ble_device.name == name_filter
        if interesting or name_match:
            result.append(
                DeviceInfo(
                    name=ble_device.name,
                    address=ble_device.address,
                    rssi=adv.rssi,
                    service_uuids=uuids,
                )
            )
    return result
