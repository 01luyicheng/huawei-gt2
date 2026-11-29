"""MockTransport 上的端到端流程测试：握手 + 业务命令（全部离线）。

覆盖：
- 握手全流程（1/1 -> 1/19 -> 1/15，已绑定时跳过 1/14 / 未绑定时含 1/14）
- 1/5 时间同步（请求/响应往返 + 设备端时间断言）
- 1/8 电量、1/7 产品信息（响应分片重组）、1/2 服务、1/3 命令、1/4 日期格式
- 请求分片（客户端 max_frame_size 较小时）
- GCM 加密模式
- 认证/解密失败分支、请求超时、命令排队、异步通知
"""

import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from huawei_gt2.client import ClientConfig, ClientError, ClientState, Gt2Client
from huawei_gt2.crypto import AuthVersion
from huawei_gt2.frames import Packet
from huawei_gt2.mock_device import MockWatch
from huawei_gt2.services import CommandError
from huawei_gt2.services.device_config import DateFormat, TimeFormat
from huawei_gt2.tlv import TLV, Command
from huawei_gt2.transport import MockTransport

SHARED_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")


@pytest.fixture()
def make_watch():
    def _make(**kwargs) -> MockWatch:
        return MockWatch(key=SHARED_KEY, **kwargs)

    return _make


def _client(watch: MockWatch, **config_kwargs) -> Gt2Client:
    config = ClientConfig(
        key=SHARED_KEY,
        client_mac="AA:BB:CC:DD:EE:FF",
        device_mac=watch.device_mac,
        **config_kwargs,
    )
    transport = MockTransport("client")
    transport.pair(watch.transport)
    return Gt2Client(transport, config)


class TestHandshake:
    def test_handshake_bonded_skips_114(self, make_watch):
        async def scenario():
            watch = make_watch(bond_status=1)
            client = _client(watch)
            await client.connect()
            assert client.state == ClientState.CONNECTED
            await client.handshake()
            assert client.state == ClientState.READY
            # 已绑定 -> 不应发送 1/14
            assert [(p.service_id, p.command_id) for p in watch.requests] == [(1, 1), (1, 19), (1, 15)]
            await client.disconnect()

        asyncio.run(scenario())

    def test_handshake_with_bond(self, make_watch):
        async def scenario():
            watch = make_watch(bond_status=0)
            client = _client(watch)
            await client.connect()
            await client.handshake()
            assert [(p.service_id, p.command_id) for p in watch.requests] == [
                (1, 1),
                (1, 19),
                (1, 15),
                (1, 14),
            ]
            await client.disconnect()

        asyncio.run(scenario())

    def test_link_params_and_nonces(self, make_watch):
        async def scenario():
            watch = make_watch(auth_version=AuthVersion.V1)
            client = _client(watch)
            await client.connect()
            await client.handshake()
            assert client.link_params.protocol_version == 2
            assert client.link_params.max_frame_size == watch.max_frame_size
            assert client.auth_version == AuthVersion.V1
            assert client.server_nonce == watch.server_nonce
            assert len(client.client_nonce) == 16
            await client.disconnect()

        asyncio.run(scenario())


class TestDeviceConfigFlow:
    def test_time_sync_full_flow(self, make_watch):
        async def scenario():
            watch = make_watch()
            client = _client(watch)
            await client.connect()
            await client.handshake()
            moment = datetime(2024, 6, 1, 12, 0, 0, tzinfo=timezone(timedelta(hours=8)))
            echo = await client.set_time(moment)
            assert echo == 1717214400
            # 手表端时间已更新（mock 以 UTC 存储时间戳）
            assert watch.device_time is not None
            assert watch.device_time.timestamp() == 1717214400.0
            # 请求为 1/5 且已解密：包含时间戳与时区
            time_req = watch.requests[-1]
            assert (time_req.service_id, time_req.command_id) == (1, 5)
            assert time_req.command.get(2).value == b"\x08\x00"
            await client.disconnect()

        asyncio.run(scenario())

    def test_battery_and_product_info(self, make_watch):
        async def scenario():
            watch = make_watch(battery_level=66)
            client = _client(watch)
            await client.connect()
            await client.handshake()
            assert await client.get_battery_level() == 66
            info = await client.get_product_info()
            assert info.product_type == 10
            assert info.software_version == "2.1.0"
            assert info.serial_number == "SN0123456789"
            assert info.product_model == "Watch GT 2 Mock"
            assert info.device_name == "Watch GT 2 (Mock)"
            await client.disconnect()

        asyncio.run(scenario())

    def test_supported_services_and_commands(self, make_watch):
        async def scenario():
            watch = make_watch()
            client = _client(watch)
            await client.connect()
            await client.handshake()
            services = await client.get_supported_services()
            assert services == watch.supported_services
            commands = await client.get_supported_commands({1: [4, 7, 8]})
            assert commands == {1: [4, 7, 8]}
            await client.disconnect()

        asyncio.run(scenario())

    def test_date_format(self, make_watch):
        async def scenario():
            watch = make_watch()
            client = _client(watch)
            await client.connect()
            await client.handshake()
            await client.set_date_format(DateFormat.DAY_FIRST, TimeFormat.HOURS_12)
            assert watch.date_format == 3
            assert watch.time_format == 1
            await client.disconnect()

        asyncio.run(scenario())


class TestFragmentationFlow:
    def test_fragmented_response_reassembly(self, make_watch):
        """设备端 max_frame_size 很小 -> 1/7 响应加密且分片，客户端须重组。"""

        async def scenario():
            watch = make_watch(max_frame_size=40)
            client = _client(watch)
            await client.connect()
            await client.handshake()
            info = await client.get_product_info()
            assert info.software_version == "2.1.0"
            assert info.device_name == "Watch GT 2 (Mock)"
            await client.disconnect()

        asyncio.run(scenario())

    def test_fragmented_request(self, make_watch):
        """客户端 max_frame_size 很小 -> 1/2 请求（43 个服务）分片发送。"""

        async def scenario():
            watch = make_watch()
            client = _client(watch, max_frame_size=32)
            await client.connect()
            await client.handshake()
            services = await client.get_supported_services()
            assert services == watch.supported_services
            # 客户端请求确实被分片了（> 1 帧）
            assert len(client.transport.sent_log) > 1
            await client.disconnect()

        asyncio.run(scenario())


class TestEncryptionModes:
    def test_gcm_mode_flow(self, make_watch):
        async def scenario():
            watch = make_watch(use_gcm=True)
            client = _client(watch)
            client.config.use_gcm = True
            await client.connect()
            await client.handshake()
            assert await client.get_battery_level() == 85
            assert await client.set_time() is not None
            await client.disconnect()

        asyncio.run(scenario())

    def test_wrong_key_yields_command_error(self):
        """客户端密钥与设备不一致 -> 加密命令解密失败 -> 设备回 FAILURE。"""

        async def scenario():
            watch = MockWatch(key=SHARED_KEY)
            config = ClientConfig(
                key=bytes.fromhex("ff" * 16),  # 错误的密钥
                client_mac="AA:BB:CC:DD:EE:FF",
                device_mac=watch.device_mac,
            )
            transport = MockTransport("client")
            transport.pair(watch.transport)
            client = Gt2Client(transport, config)
            await client.connect()
            await client.handshake()  # 认证摘要不依赖连接密钥，可通过
            with pytest.raises(CommandError) as exc_info:
                await client.get_battery_level()
            assert exc_info.value.result == 100001
            await client.disconnect()

        asyncio.run(scenario())


class TestRobustness:
    def test_request_timeout(self):
        """设备不响应 -> 请求超时；超时后可继续发起新请求。"""

        class DeafWatch(MockWatch):
            def _handle_battery(self, packet):  # 故意不响应 1/8
                pass

        async def scenario():
            watch = DeafWatch(key=SHARED_KEY)
            client = _client(watch, request_timeout=0.2)
            await client.connect()
            await client.handshake()
            with pytest.raises(asyncio.TimeoutError):
                await client.get_battery_level()
            # 超时后锁应释放，可继续请求其他命令
            echo = await client.set_time()
            assert echo is not None
            await client.disconnect()

        asyncio.run(scenario())

    def test_commands_queue_serially(self, make_watch):
        """并发发起多个命令：按队列串行处理，全部成功。"""

        async def scenario():
            watch = make_watch()
            client = _client(watch)
            await client.connect()
            await client.handshake()
            results = await asyncio.gather(
                client.get_battery_level(),
                client.set_time(),
                client.get_product_info(),
            )
            battery, echo, info = results
            assert battery == 85
            assert echo is not None
            assert info.serial_number == "SN0123456789"
            await client.disconnect()

        asyncio.run(scenario())

    def test_async_notification(self, make_watch):
        """无关联包（如 1/27 电量推送）交给 notification_handler。"""

        async def scenario():
            watch = make_watch()
            client = _client(watch)
            received: list[Packet] = []
            client.notification_handler = received.append
            await client.connect()
            await client.handshake()
            # 模拟设备主动推送（未加密）
            watch._send(Packet(1, 27, Command([TLV(1, b"\x40")])), encrypted=False)
            await asyncio.sleep(0.05)
            assert [(p.service_id, p.command_id) for p in received] == [(1, 27)]
            assert received[0].command.get(1).value == b"\x40"
            await client.disconnect()

        asyncio.run(scenario())

    def test_connect_before_handshake_required(self):
        async def scenario():
            watch = MockWatch(key=SHARED_KEY)
            client = _client(watch)
            with pytest.raises(ClientError):
                await client.handshake()  # 未 connect()

        asyncio.run(scenario())
