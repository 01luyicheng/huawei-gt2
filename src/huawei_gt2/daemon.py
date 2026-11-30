"""持久连接守护进程：让电脑代替手机，长期保持与 GT 2 的 RFCOMM 链路。

核心职责：
- 建立并保持 RFCOMM 数据通道（GT2 的实际链路，channel 17）；
- 周期性校准手表时钟（1/5 SetTime）；
- 断线自动重连（指数退避）；
- 提供可插拔回调：连接上线/下线、时间同步、天气推送、健康拉取（后续接入 weather/fitness 模块）。

设计：client 层已做 BR/EDR 模式（跳过 1/15/1/14 绑定、命令明文），此处只负责链路生命周期与调度。

真机验证状态：RFCOMM channel 17 + LPv2 握手（1/1 → 1/19）→ READY 已跑通，SetTime 已回显正确时间。
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass

from .client import ClientConfig, ClientError, Gt2Client, HandshakeError
from .rfcomm import RfcommTransport
from .transport import BaseTransport, MockTransport

logger = logging.getLogger(__name__)

DEFAULT_RECONNECT_BASE = 2.0  # 秒，指数退避底数
DEFAULT_RECONNECT_MAX = 60.0  # 秒，最大退避


@dataclass
class DaemonConfig:
    address: str = ""
    channel: int = 17
    client_mac: str = "AA:BB:CC:DD:EE:FF"
    device_mac: str = "00:00:00:00:00:00"
    key: bytes | None = None
    # 时间同步间隔（秒），0 表示只在连上后同步一次
    time_sync_interval: int = 3600
    # 是否用模拟传输（离线演示/测试）
    mock: bool = False


@dataclass
class SessionInfo:
    connected_at: float | None = None
    handshaked_at: float | None = None
    last_time_sync: float | None = None
    reconnect_count: int = 0
    last_error: str | None = None


class Gt2Daemon:
    """GT 2 长连接守护。"""

    def __init__(self, config: DaemonConfig | None = None) -> None:
        self.config = config or DaemonConfig()
        self.client: Gt2Client | None = None
        self.transport: BaseTransport | None = None
        self._session = SessionInfo()
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None
        self._lock = asyncio.Lock()

        # 可插拔回调（子类或外部赋值）：
        self.on_connect = None  # (client) -> awaitable
        self.on_disconnect = None  # () -> awaitable
        self.on_time_synced = None  # (timestamp) -> awaitable

    # ------------------------------------------------------------------
    # 生命周期
    # ------------------------------------------------------------------
    async def start(self) -> None:
        self._stop.clear()
        self._task = asyncio.create_task(self._run_loop())
        logger.info("GT2 守护已启动（地址=%s，mock=%s）", self.config.address, self.config.mock)

    async def stop(self) -> None:
        self._stop.set()
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):  # noqa: BLE001
                pass
            self._task = None
        await self._disconnect_safe()
        logger.info("GT2 守护已停止")

    # ------------------------------------------------------------------
    # 主循环
    # ------------------------------------------------------------------
    async def _run_loop(self) -> None:
        backoff = DEFAULT_RECONNECT_BASE
        while not self._stop.is_set():
            try:
                await self._ensure_connected()
                backoff = DEFAULT_RECONNECT_BASE
                # 连上后：首次立即同步时间，之后按 interval 循环
                if self.config.time_sync_interval > 0:
                    await self._periodic_time_sync()
                else:
                    await self._sync_time_once()
                # 维持连接，直到断线或停止
                await self._wait_until_disconnect_or_stop()
            except asyncio.CancelledError:
                raise
            except HandshakeError as exc:
                self._session.last_error = f"握手失败: {exc}"
                logger.warning("%s（%ds 后重试）", self._session.last_error, backoff)
                await self._sleep_with_stop(backoff)
                backoff = min(backoff * 2, DEFAULT_RECONNECT_MAX)
                self._session.reconnect_count += 1
            except (ClientError, OSError, asyncio.TimeoutError) as exc:
                self._session.last_error = type(exc).__name__ + ": " + str(exc)
                logger.warning("链路异常: %s（%ds 后重试）", self._session.last_error, backoff)
                await self._sleep_with_stop(backoff)
                backoff = min(backoff * 2, DEFAULT_RECONNECT_MAX)
                self._session.reconnect_count += 1
        await self._disconnect_safe()

    async def _ensure_connected(self) -> None:
        async with self._lock:
            if self.client is not None and self.client.state.name == "READY":
                return
            await self._disconnect_safe()
            self.transport = self._build_transport()
            self.client = Gt2Client(self.transport, self._build_config())
            await self.client.connect()
            await self.client.handshake()
            self._session.connected_at = time.monotonic()
            self._session.handshaked_at = self._session.connected_at
            logger.info("与手表建立 LPv2 会话（READY）")
            if self.on_connect is not None:
                try:
                    await self.on_connect(self.client)
                except Exception:  # noqa: BLE001
                    logger.exception("on_connect 回调异常")

    def _build_transport(self) -> BaseTransport:
        if self.config.mock:
            # 离线演示：配对一个 MockWatch 作为设备端，形成完整闭环
            from .mock_device import MockWatch  # noqa: PLC0415

            watch = MockWatch(
                key=self._effective_key(),
                device_mac=self.config.device_mac
                if self.config.device_mac != "00:00:00:00:00:00"
                else "6C:B7:49:11:22:33",
                auth_version=2,
                use_gcm=False,
            )
            self._mock_watch = watch
            client_transport = MockTransport("daemon", mtu=244)
            client_transport.pair(watch.transport)
            return client_transport
        return RfcommTransport(self.config.address, channel=self.config.channel)

    def _effective_key(self) -> bytes:
        """mock 模式下两端必须用同一密钥；真实 BR 模式密钥不参与应用层加密。"""
        return self.config.key if self.config.key is not None else bytes(16)

    def _build_config(self) -> ClientConfig:
        return ClientConfig(
            key=self._effective_key(),
            client_mac=self.config.client_mac,
            device_mac=self.config.device_mac,
            skip_bond=True,
            skip_encryption=True,
            request_timeout=30.0,
        )

    async def _periodic_time_sync(self) -> None:
        while not self._stop.is_set():
            await self._sync_time_once()
            # 按间隔休眠，途中若停止则提前退出
            await self._sleep_with_stop(self.config.time_sync_interval)

    async def _sync_time_once(self) -> None:
        assert self.client is not None
        try:
            echo = await self.client.set_time()
            self._session.last_time_sync = time.monotonic()
            logger.info("时钟已同步（设备回显: %s）", echo)
            if self.on_time_synced is not None:
                try:
                    await self.on_time_synced(echo)
                except Exception:  # noqa: BLE001
                    logger.exception("on_time_synced 回调异常")
        except Exception as exc:  # noqa: BLE001
            logger.warning("时间同步失败: %s", exc)
            raise

    async def _wait_until_disconnect_or_stop(self) -> None:
        assert self.client is not None
        while not self._stop.is_set():
            if self.client.state.name != "READY":
                logger.info("会话不再 READY，准备重连")
                return
            await asyncio.sleep(2.0)

    async def _disconnect_safe(self) -> None:
        if self.client is not None:
            try:
                await self.client.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self.client = None
        if self.transport is not None:
            try:
                await self.transport.disconnect()
            except Exception:  # noqa: BLE001
                pass
            self.transport = None
        if self._session.connected_at is not None:
            self._session.connected_at = None
        if self.on_disconnect is not None:
            try:
                await self.on_disconnect()
            except Exception:  # noqa: BLE001
                logger.exception("on_disconnect 回调异常")

    async def _sleep_with_stop(self, seconds: float) -> None:
        try:
            await asyncio.wait_for(self._stop.wait(), timeout=seconds)
        except asyncio.TimeoutError:
            pass

    # ------------------------------------------------------------------
    # 状态
    # ------------------------------------------------------------------
    @property
    def is_ready(self) -> bool:
        return self.client is not None and self.client.state.name == "READY"

    def status(self) -> dict:
        return {
            "connected": self.is_ready,
            "address": self.config.address,
            "channel": self.config.channel,
            "mock": self.config.mock,
            "reconnect_count": self._session.reconnect_count,
            "last_error": self._session.last_error,
            "last_time_sync": self._session.last_time_sync,
        }


async def run_forever(config: DaemonConfig) -> None:
    """便捷入口：创建守护并运行直到被中断。"""
    daemon = Gt2Daemon(config)
    await daemon.start()
    try:
        while not daemon._stop.is_set():
            await asyncio.sleep(1)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await daemon.stop()


def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(prog="hwgt2-daemon", description="GT 2 持久连接守护进程")
    parser.add_argument("--address", default="", help="手表蓝牙 MAC（mock 模式可不填）")
    parser.add_argument("--channel", type=int, default=17, help="RFCOMM channel（GT2 通常为 17）")
    parser.add_argument("--client-mac", default="AA:BB:CC:DD:EE:FF")
    parser.add_argument("--device-mac", default="00:00:00:00:00:00")
    parser.add_argument("--key", default=None, help="16 字节密钥（32 位十六进制），BR 模式下通常可留空")
    parser.add_argument("--time-interval", type=int, default=3600, help="时间同步间隔（秒）")
    parser.add_argument("--mock", action="store_true", help="离线模拟（不连真表）")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    key = None
    if args.key:
        key = bytes.fromhex(args.key.replace(" ", ""))

    asyncio.run(
        run_forever(
            DaemonConfig(
                address=args.address,
                channel=args.channel,
                client_mac=args.client_mac,
                device_mac=args.device_mac,
                key=key,
                time_sync_interval=args.time_interval,
                mock=args.mock,
            )
        )
    )


if __name__ == "__main__":
    main()
