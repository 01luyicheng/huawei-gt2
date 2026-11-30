"""经典蓝牙 RFCOMM 传输层（华为 GT 2 实际使用链路）。

关键事实（2026-11-30 调机后确定）：
- GT 2（含 2e / 2 Pro）连接类型为 BT_CLASSIC，不是 BLE GATT。
- Gadgetbridge：`HuaweiWatchGT2Coordinator extends HuaweiBRCoordinator`，
  `getConnectionType() = BT_CLASSIC`，`HuaweiBRSupport extends AbstractBTBRDeviceSupport`，
  数据通道为 RFCOMM socket 建立到 SDP 服务 `82FF3820-8411-400C-B85A-55BDB32CF060`
  的通道上。https://codeberg.org/Freeyourgadget/Gadgetbridge/...
- LPv2 帧格式（0x5A ... CRC16）与 TLV/加密层本身与 BLE 版本相同，仅传输介质不同，
  因此复用 frames/tlv/crypto/client 一层，只需把传输层换掉即可。

Linux 实现要点：
- AF_BLUETOOTH + BTPROTO_RFCOMM 已在本环境验证可用（Python 3.14 socket 模块暴露）。
- SDP 解析可用 `sdptool browse <MAC> <UUID>`（bluez-utils）或 D-Bus SDP API；本实现
  允许调用外部 `sdptool`（子进程），失败时报错。
"""

from __future__ import annotations

import asyncio
import logging
import socket
import subprocess

from .transport import BaseTransport, TransportError

logger = logging.getLogger(__name__)

#: Huawei 私有 SDP 服务 UUID（RFCOMM 目标）
UUID_HUAWEI_SDP = "82FF3820-8411-400C-B85A-55BDB32CF060"


class RfcommTransport(BaseTransport):
    """通过蓝牙经典 RFCOMM 建立 LPv2 数据流（GT 2 的实际链路）。

    - 连接流程：resolve SDP channel（sdptool）→
      然后 socket(AF_BLUETOOTH, SOCK_STREAM, BTPROTO_RFCOMM).connect((MAC, channel))
    - 读：socket.recv → _deliver；写：socket.sendall（可配置 write_response=False）
    - mtu：RFCOMM 通道的 MTU 一般为 32768（BD_RFCOMM），本实现返回该值或 None。
    """

    def __init__(
        self,
        address: str,
        channel: int = -1,  # -1 表示自动走 SDP 解析；>=0 时直接使用该 channel
        sdp_uuid: str = UUID_HUAWEI_SDP,
        write_response: bool = False,
        connect_timeout: float = 15.0,
    ) -> None:
        super().__init__()
        self.address = address
        self.channel = channel
        self.sdp_uuid = sdp_uuid
        self.write_response = write_response
        self.connect_timeout = connect_timeout
        self._sock: socket.socket | None = None
        self._connected = False
        self._buf = bytearray()
        self._read_task: asyncio.Task[None] | None = None

    # -- 地址解析 -----------------------------------------------------------
    def get_rfcomm_channel(self) -> int:
        """通过 sdptool 解析 RFCOMM channel（仅在 channel=-1 时调用）。

        对 GT 2 实测结果：华为私有服务 82FF3820 不出现在 `sdptool browse` 的
        Service Name 列表中（位于缺失的 RecHandle 0x10005），但 SerialPort
        (0x1101) 在 Channel 17 上——这是 LPv2 数据通道。因此本函数优先找
        Serial Port 服务的 channel，其次退回任意 RFCOMM channel。
        """
        out = subprocess.run(
            ["sdptool", "browse", self.address],
            capture_output=True,
            text=True,
            timeout=15,
        )
        text = out.stdout + out.stderr
        # 按 Service 段解析：收集每个服务的 channel 与其 Service Class ID
        serial_channel = -1
        any_channel = -1
        cur_service = ""
        for line in text.splitlines():
            stripped = line.strip()
            if stripped.startswith("Service Name:"):
                cur_service = stripped[len("Service Name:") :].strip()
            if "0x1101" in stripped:  # Serial Port 服务类
                # 该服务块的 channel 一般紧邻其后；先在下方查找
                pass
            if stripped.startswith("Channel:"):
                digits = [c for c in stripped if c.isdigit()]
                if digits:
                    try:
                        ch = int("".join(digits))
                        if ch > 0 and any_channel < 0:
                            any_channel = ch
                        if "serial" in cur_service.lower() and serial_channel < 0:
                            serial_channel = ch
                    except ValueError:
                        pass
        chosen = serial_channel if serial_channel > 0 else any_channel
        if chosen > 0:
            logger.info("解析到 RFCOMM channel=%d（%s）", chosen,
                        "SerialPort" if serial_channel > 0 else "任意 RFCOMM")
            return chosen
        # 回退：GT 2 实测数据通道为 SerialPort channel 17。设备已连接时
        # sdptool 可能报 "Host is down"，此时直接使用已知 channel。
        logger.warning("sdptool 未解析出 RFCOMM channel，回退到 GT 2 已知 channel 17")
        return 17

    # -- 生命周期 -----------------------------------------------------------
    async def connect(self) -> None:
        loop = asyncio.get_running_loop()
        # 直接用同步 socket 在线程池里跑，避免事件循环卡死
        await asyncio.wait_for(
            loop.run_in_executor(None, self._socket_connect_sync),
            timeout=self.connect_timeout,
        )
        self._connected = True
        self._read_task = asyncio.get_running_loop().create_task(self._read_loop())

    def _socket_connect_sync(self) -> None:
        if self.channel < 0:
            self.channel = self.get_rfcomm_channel()
        s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
        s.settimeout(20.0)  # 仅连接阶段设超时；连上后转阻塞，避免 recv 超时杀死读循环
        s.connect((self.address, self.channel))
        s.settimeout(None)
        self._sock = s
        self._connected = True

    async def _read_loop(self) -> None:
        assert self._sock is not None
        while True:
            try:
                data = await asyncio.get_running_loop().run_in_executor(None, self._sock.recv, 65536)
            except (OSError, TimeoutError) as exc:
                # recv 期间发生 IO 错误（socket 已关闭 / 连接断开）
                logger.debug("RFCOMM 读循环 IO 错误: %s", exc)
                break
            if not data:
                logger.info("RFCOMM 连接被对端关闭（EOF）")
                break
            self._deliver(data)
        self._connected = False
        if self.disconnect_handler is not None:
            self.disconnect_handler()

    async def disconnect(self) -> None:
        if self._read_task is not None:
            self._read_task.cancel()
            try:
                await self._read_task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self._read_task = None
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._sock = None
        self._connected = False

    async def send(self, data: bytes) -> None:
        if not self._connected or self._sock is None:
            raise TransportError("RfcommTransport 未连接")
        if self.write_response:
            self._sock.sendall(data)
        else:
            # RFCOMM socket 为流协议，write_response 语义在 RFCOMM 里没有对应；
            # 这里直接 sendall（流语义下无需 response）。
            self._sock.sendall(data)

    @property
    def is_connected(self) -> bool:
        return self._connected

    @property
    def mtu(self) -> int | None:
        # RFCOMM 典型 MTU 为 32768（BD_RFCOMM）
        return 32768
