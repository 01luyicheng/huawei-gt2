"""FitnessData 服务（service 7）的单元测试：请求构造、TLV 往返、解析。

覆盖：
- 7/2 SetUserInfo（用户健康信息）build/parse；
- 7/21 GetUserInfo（宽松解析）；
- 7/3 GetTodayTotals（今日汇总 + 活动分块）；
- 7/22 TruSleepState、7/23 HeartRateMonitorState；
- 7/10/7/11 步数计数/分块、7/12/7/13 睡眠计数/分段；
- 23/7 WorkoutCount 等运动命令（与 workout 测试互补）；
- MockTransport 全流程：握手 -> 各健康命令 -> 解析（sync_fitness 流程骨架）。
"""

import asyncio

from huawei_gt2.client import ClientConfig, Gt2Client
from huawei_gt2.frames import Packet
from huawei_gt2.mock_device import MockWatch
from huawei_gt2.services import TAG_RESULT, ResultCode
from huawei_gt2.services.fitness import (
    ActivityTotals,
    GetTodayTotalsCmd,
    GetUserInfoCmd,
    HeartRateMonitorCmd,
    MotionType,
    SetUserInfoCmd,
    Sex,
    SleepCountCmd,
    SleepDataCmd,
    SleepSegment,
    StepCountCmd,
    StepDataCmd,
    StepSample,
    TodayTotals,
    TruSleepCmd,
    UserInfo,
    _pack_birthday,
)
from huawei_gt2.services.workout import WorkoutCountCmd
from huawei_gt2.tlv import TLV, Command, encode_int
from huawei_gt2.transport import MockTransport

SHARED_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")


def _packet(sid: int, cid: int, *tlvs: TLV) -> Packet:
    return Packet(service_id=sid, command_id=cid, command=Command(list(tlvs)))


def _nested(*tlvs: TLV) -> TLV:
    """构造嵌套 TLV：tag 0x81（129）包裹内部 TLV。"""
    return TLV(0x81, Command(list(tlvs)).encode())


def _ok() -> TLV:
    return TLV(TAG_RESULT, encode_int(int(ResultCode.OK), 4))


def _result_packet(sid: int, cid: int, command_tlvs: list[TLV]) -> Packet:
    return Packet(service_id=sid, command_id=cid, command=Command([*command_tlvs, _ok()]))


class FitnessMockWatch(MockWatch):
    """补全 7/x / 23/x 健康命令的 Mock 设备端（test 专用子类）。"""

    def _on_body(self, body: bytes) -> None:
        packet = Packet.from_payload(body)
        packet = self._maybe_decrypt(packet)
        self.requests.append(packet)
        handlers = {
            (1, 1): self._handle_link_params,
            (1, 19): self._handle_auth,
            (1, 15): self._handle_bond_params,
            (1, 14): self._handle_bond,
            (7, 3): self._handle_today_totals,
            (7, 21): self._handle_get_user_info,
            (7, 22): self._handle_tru_sleep,
            (7, 23): self._handle_heart_rate_monitor,
            (7, 10): self._handle_step_count,
            (7, 12): self._handle_sleep_count,
            (7, 11): self._handle_step_data,
            (7, 13): self._handle_sleep_data,
            (23, 7): self._handle_workout_count,
        }
        handler = handlers.get((packet.service_id, packet.command_id))
        if handler is None:
            self.unhandled.append(packet)
            return
        try:
            handler(packet)
        except Exception:  # noqa: BLE001
            self.unhandled.append(packet)
            fail = Packet(
                packet.service_id,
                packet.command_id,
                Command([TLV(TAG_RESULT, encode_int(int(ResultCode.FAILURE), 4))]),
            )
            self._send(fail, encrypted=True)

    def _handle_today_totals(self, packet: Packet) -> None:
        activity = Command(
            [
                TLV(4, encode_int(1, 1)),
                TLV(5, encode_int(5000, 2)),
                TLV(6, encode_int(180, 2)),
                TLV(7, encode_int(3500, 2)),
                TLV(8, encode_int(60, 2)),
                TLV(10, encode_int(175, 1)),
            ]
        ).encode()
        container = _nested(
            TLV(2, encode_int(350, 2)),  # 总卡路里 kcal
            TLV(9, encode_int(1717296000, 4) + bytes([80])),  # 最近心率：ts + bpm
            TLV(131, activity),
        )
        resp = _result_packet(7, 3, [container])
        self._send(resp, encrypted=True)

    def _handle_get_user_info(self, packet: Packet) -> None:
        resp = _result_packet(
            7,
            21,
            [TLV(1, encode_int(175, 1)), TLV(2, encode_int(65, 1)), TLV(3, encode_int(40, 1))],
        )
        self._send(resp, encrypted=False)

    def _handle_tru_sleep(self, packet: Packet) -> None:
        resp = _result_packet(7, 22, [TLV(1, encode_int(1, 1))])
        self._send(resp, encrypted=True)

    def _handle_heart_rate_monitor(self, packet: Packet) -> None:
        resp = _result_packet(7, 23, [TLV(1, encode_int(1, 1))])
        self._send(resp, encrypted=True)

    def _handle_step_count(self, packet: Packet) -> None:
        resp = _result_packet(7, 10, [_nested(TLV(2, encode_int(2, 2)))])
        self._send(resp, encrypted=True)

    def _handle_sleep_count(self, packet: Packet) -> None:
        resp = _result_packet(7, 12, [_nested(TLV(2, encode_int(1, 2)))])
        self._send(resp, encrypted=True)

    def _handle_step_data(self, packet: Packet) -> None:
        payload = bytes([0x02]) + (750).to_bytes(2, "big")  # bitmap1=2（步数）+ 750
        block = Command([TLV(5, b"\x0c"), TLV(6, payload)]).encode()
        resp = _result_packet(
            7,
            11,
            [
                _nested(
                    TLV(2, encode_int(0, 2)),
                    TLV(3, encode_int(1717296000, 4)),
                    TLV(0x84, block),
                )
            ],
        )
        self._send(resp, encrypted=True)

    def _handle_sleep_data(self, packet: Packet) -> None:
        start = 1717296000
        segment_time = start.to_bytes(4, "big") + (90).to_bytes(2, "big")  # 起始 + 持续分钟
        block = Command([TLV(4, b"\x02"), TLV(5, segment_time)]).encode()
        resp = _result_packet(
            7,
            13,
            [_nested(TLV(2, encode_int(0, 2)), TLV(0x83, block))],
        )
        self._send(resp, encrypted=True)

    def _handle_workout_count(self, packet: Packet) -> None:
        entry = Command(
            [TLV(6, encode_int(100, 2)), TLV(7, encode_int(5, 2)), TLV(8, encode_int(12, 2))]
        ).encode()
        resp = _result_packet(
            23,
            7,
            [
                _nested(
                    TLV(2, encode_int(1, 2)),
                    TLV(0x85, entry),
                )
            ],
        )
        self._send(resp, encrypted=True)


def _client(watch: MockWatch) -> Gt2Client:
    config = ClientConfig(key=SHARED_KEY)
    transport = MockTransport("client")
    transport.pair(watch.transport)
    return Gt2Client(transport, config)


# ---------------------------------------------------------------------------
# 7/2 SetUserInfo
# ---------------------------------------------------------------------------
class TestSetUserInfo:
    def test_build_request_fields(self):
        birthday = 2000 << 16 | 1 << 8 | 1  # 2000-01-01，打包后 year(2B)+month(1B)+day(1B)
        packet = SetUserInfoCmd.build_request(height_cm=175, weight_kg=65, age=30, birthday=birthday, sex=Sex.MALE)
        assert (packet.service_id, packet.command_id) == (7, 2)
        tlvs = {t.tag: t.value for t in packet.command}
        assert tlvs[SetUserInfoCmd.Tags.HEIGHT] == encode_int(175, 1)
        assert tlvs[SetUserInfoCmd.Tags.WEIGHT] == encode_int(65, 1)
        assert tlvs[SetUserInfoCmd.Tags.AGE] == encode_int(30, 1)
        assert tlvs[SetUserInfoCmd.Tags.BIRTHDAY] == _pack_birthday(birthday)
        assert tlvs[SetUserInfoCmd.Tags.SEX] == encode_int(int(Sex.MALE), 1)
        assert tlvs[SetUserInfoCmd.Tags.WAIST_MEDIAN] == encode_int(int(175 * 0.42), 1)
        assert tlvs[SetUserInfoCmd.Tags.WAIST_MAX] == encode_int(int(175 * 0.83), 1)

    def test_parse_response(self):
        packet = _packet(
            7,
            2,
            TLV(SetUserInfoCmd.Tags.HEIGHT, encode_int(175, 1)),
            TLV(SetUserInfoCmd.Tags.WEIGHT, encode_int(65, 1)),
            TLV(SetUserInfoCmd.Tags.AGE, encode_int(40, 1)),
            TLV(SetUserInfoCmd.Tags.SEX, encode_int(int(Sex.FEMALE), 1)),
            TLV(SetUserInfoCmd.Tags.VO2_MAX, encode_int(50, 1)),
        )
        info = SetUserInfoCmd.parse_response(packet)
        assert info.height_cm == 175
        assert info.weight_kg == 65
        assert info.age == 40
        assert info.sex is Sex.FEMALE
        assert info.vo2_max == 50


# ---------------------------------------------------------------------------
# 7/21 GetUserInfo
# ---------------------------------------------------------------------------
class TestGetUserInfo:
    def test_parse_response(self):
        packet = _packet(7, 21, TLV(1, encode_int(170, 1)), TLV(99, b"\xde\xad"))
        info = GetUserInfoCmd.parse_response(packet)
        assert info.height_cm == 170
        assert 99 in info.extra


# ---------------------------------------------------------------------------
# 7/3 GetTodayTotals
# ---------------------------------------------------------------------------
class TestTodayTotals:
    def test_parse_response(self):
        container = _nested(
            TLV(2, encode_int(350, 2)),
            TLV(9, encode_int(1717296000, 4) + bytes([80])),
            TLV(
                131,
                Command(
                    [
                        TLV(4, encode_int(1, 1)),  # 运动类型：行走
                        TLV(5, encode_int(5000, 2)),
                        TLV(6, encode_int(180, 2)),
                        TLV(7, encode_int(3500, 2)),
                        TLV(8, encode_int(60, 2)),
                        TLV(10, encode_int(175, 1)),
                    ]
                ).encode(),
            ),
        )
        packet = _result_packet(7, 3, [container])
        totals = GetTodayTotalsCmd.parse_response(packet)
        assert totals.total_calories == 350
        assert len(totals.activities) == 1
        activity = totals.activities[0]
        assert isinstance(activity, ActivityTotals)
        assert activity.type == MotionType.WALKING
        assert activity.steps == 5000
        assert activity.calories == 180
        assert activity.distance == 3500
        assert activity.time_minutes == 60.0
        assert totals.heart_rate is not None
        assert totals.heart_rate.rate == 80
        assert totals.heart_rate.time is not None

    def test_build_request(self):
        packet = GetTodayTotalsCmd.build_request()
        assert (packet.service_id, packet.command_id) == (7, 3)
        assert [t.tag for t in packet.command] == [1]
        assert packet.command.get(1).value == b""


# ---------------------------------------------------------------------------
# 7/22 / 7/23
# ---------------------------------------------------------------------------
class TestHealthStateCmds:
    def test_tru_sleep_build_and_parse(self):
        packet = TruSleepCmd.build_request(True)
        assert (packet.service_id, packet.command_id) == (7, 22)
        assert packet.command.get(1).value == b"\x01"
        assert TruSleepCmd.parse_response(_result_packet(7, 22, [TLV(1, encode_int(1, 1))])) is True
        assert TruSleepCmd.parse_response(_result_packet(7, 22, [TLV(1, encode_int(0, 1))])) is False

    def test_heart_rate_monitor_build_and_parse(self):
        assert HeartRateMonitorCmd.build_request(False).command.get(1).value == b"\x00"
        assert HeartRateMonitorCmd.parse_response(_result_packet(7, 23, [TLV(1, encode_int(1, 1))])) is True


# ---------------------------------------------------------------------------
# 步数 / 睡眠 分块
# ---------------------------------------------------------------------------
class TestStepAndSleepBlocks:
    def test_step_data_parse(self):
        payload = bytes([0x02]) + (750).to_bytes(2, "big")
        packet = _result_packet(
            7,
            11,
            [
                _nested(
                    TLV(2, encode_int(0, 2)),
                    TLV(3, encode_int(1717296000, 4)),
                    TLV(0x84, Command([TLV(5, b"\x0c"), TLV(6, payload)]).encode()),
                )
            ],
        )
        samples = StepDataCmd.parse_response(packet)
        assert len(samples) == 1
        sample: StepSample = samples[0]
        assert sample.timestamp == 1717296000 + 60 * 12
        assert sample.steps == 750

    def test_heart_rate_bitmap_single_byte(self):
        payload = bytes([0x40, 95])  # bitmap1=0x40 -> 心率单字节
        packet = _result_packet(
            7,
            11,
            [_nested(TLV(3, encode_int(0, 4)), TLV(0x84, Command([TLV(5, b"\x00"), TLV(6, payload)]).encode()))],
        )
        samples = StepDataCmd.parse_response(packet)
        assert samples[0].heart_rate == 95

    def test_sleep_data_parse(self):
        start = 1717296000
        segment_time = start.to_bytes(4, "big") + (90).to_bytes(2, "big")
        packet = _result_packet(
            7,
            13,
            [_nested(TLV(2, encode_int(0, 2)), TLV(0x83, Command([TLV(4, b"\x02"), TLV(5, segment_time)]).encode()))],
        )
        segments = SleepDataCmd.parse_response(packet)
        assert len(segments) == 1
        segment = segments[0]
        assert isinstance(segment, SleepSegment)
        assert segment.type == 2
        assert segment.start_ts == start
        assert segment.end_ts == start + 90 * 60

    def test_sleep_count_parse(self):
        packet = _result_packet(7, 12, [_nested(TLV(2, encode_int(3, 2)))])
        assert SleepCountCmd.parse_response(packet) == 3


# ---------------------------------------------------------------------------
# 23/7 WorkoutCount
# ---------------------------------------------------------------------------
class TestWorkoutCount:
    def test_parse_response(self):
        entry = Command(
            [TLV(6, encode_int(100, 2)), TLV(7, encode_int(5, 2)), TLV(8, encode_int(12, 2)), TLV(9, encode_int(3, 2))]
        ).encode()
        packet = _result_packet(
            23,
            7,
            [_nested(TLV(2, encode_int(1, 2)), TLV(0x85, entry))],
        )
        result = WorkoutCountCmd.parse_response(packet)
        assert result.count == 1
        summary = result.items[0]
        assert summary.number == 100
        assert summary.data_count == 5
        assert summary.pace_count == 12
        assert summary.segments_count == 3


# ---------------------------------------------------------------------------
# MockTransport 全流程：sync_fitness 骨架（握手 -> 7/21/7/3/7/22/7/23 -> 解析）
# ---------------------------------------------------------------------------
class TestFitnessFlow:
    def test_sync_fitness_flow_over_mock_transport(self):
        """握手后按 sync_fitness 的编排顺序拉取用户信息与今日汇总并解析。"""

        async def scenario():
            watch = FitnessMockWatch(key=SHARED_KEY)
            client = _client(watch)
            await client.connect()
            await client.handshake()
            user = await client.request(GetUserInfoCmd.build_request())
            info: UserInfo = GetUserInfoCmd.parse_response(user)
            assert info.height_cm == 175
            totals = await client.request(GetTodayTotalsCmd.build_request(), encrypted=True)
            parsed: TodayTotals = GetTodayTotalsCmd.parse_response(totals)
            assert parsed.total_calories == 350
            assert parsed.heart_rate is not None
            assert parsed.heart_rate.rate == 80
            assert len(parsed.activities) == 1
            sleep_state = await client.request(TruSleepCmd.build_request(True))
            assert TruSleepCmd.parse_response(sleep_state) is True
            hr_state = await client.request(HeartRateMonitorCmd.build_request(True))
            assert HeartRateMonitorCmd.parse_response(hr_state) is True
            await client.disconnect()

        asyncio.run(scenario())

    def test_step_and_workout_flow_over_mock_transport(self):
        async def scenario():
            watch = FitnessMockWatch(key=SHARED_KEY)
            client = _client(watch)
            await client.connect()
            await client.handshake()
            count = await client.request(
                StepCountCmd.build_request(start=0, end=1717296000), encrypted=True
            )
            assert StepCountCmd.parse_response(count) == 2
            workout = await client.request(WorkoutCountCmd.build_request(start=0, end=1717296000))
            assert WorkoutCountCmd.parse_response(workout).count == 1
            await client.disconnect()

        asyncio.run(scenario())
