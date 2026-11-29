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
        """通过 sdptool 解析 RFCOMM channel（仅在 channel=-1 时调用）。"""
        out = subprocess.run(
            ["sdptool", "browse", "hci0", self.address, self.sdp_uuid],
            capture_output=True,
            text=True,
            timeout=15,
        )
        text = out.stdout + out.stderr
        # bluez sdptool 输出中形如 "[channel 5]" 或 "Channel: 5"
        for line in text.splitlines():
            low = line.lower()
            if "channel" in low:
                digits = [c for c in line if c.isdigit()]
                if digits:
                    try:
                        ch = int("".join(digits))
                        if ch > 0:
                            return ch
                    except ValueError:
                        continue
        raise TransportError(
            f"sdptool 未找到 SDP 服务 {self.sdp_uuid} 的 RFCOMM channel（输出:\n{text[:500]}）"
        )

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
        s.settimeout(20.0)
        s.connect((self.address, self.channel))
        self._sock = s

    async def _read_loop(self) -> None:
        assert self._sock is not None
        while True:
            data = await asyncio.get_running_loop().run_in_executor(None, self._sock.recv, 65536)
            if not data:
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
