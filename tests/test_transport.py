"""transport.py 的单元测试：MockTransport 回环与接口行为。"""

import asyncio

import pytest

from huawei_gt2.transport import (
    DEFAULT_MAX_FRAME_SIZE,
    UUID_HUAWEI_READ,
    UUID_HUAWEI_SERVICE,
    UUID_HUAWEI_WRITE,
    MockTransport,
    TransportError,
    create_mock_pair,
)


def test_uuid_constants():
    # 协议事实：与 Gadgetbridge HuaweiConstants.java / huawei-lpv2 protocol.py 一致
    assert UUID_HUAWEI_SERVICE == "0000fe86-0000-1000-8000-00805f9b34fb"
    assert UUID_HUAWEI_WRITE == "0000fe01-0000-1000-8000-00805f9b34fb"
    assert UUID_HUAWEI_READ == "0000fe02-0000-1000-8000-00805f9b34fb"


def test_mock_pair_loopback():
    async def scenario():
        client_end, device_end = create_mock_pair()
        received: list[bytes] = []
        device_end.data_handler = received.append
        await client_end.connect()
        await client_end.send(b"\x5a\x00\x01\x00")
        await asyncio.sleep(0)  # 让投递任务执行
        assert received == [b"\x5a\x00\x01\x00"]
        assert client_end.mtu == DEFAULT_MAX_FRAME_SIZE
        assert client_end.is_connected
        await client_end.disconnect()
        assert not client_end.is_connected

    asyncio.run(scenario())


def test_mock_send_before_connect_raises():
    transport = MockTransport()
    with pytest.raises(TransportError):
        asyncio.run(transport.send(b"data"))


def test_mock_send_without_peer_raises():
    async def scenario():
        transport = MockTransport()
        await transport.connect()
        with pytest.raises(TransportError):
            await transport.send(b"data")

    asyncio.run(scenario())


def test_mock_latency_delay():
    async def scenario():
        a, b = MockTransport("a", latency=0.05), MockTransport("b")
        a.pair(b)
        got: list[bytes] = []
        b.data_handler = got.append
        await a.connect()
        await a.send(b"ping")
        # latency 在 send() 内部等待后才投递
        assert got == [b"ping"]

    asyncio.run(scenario())
