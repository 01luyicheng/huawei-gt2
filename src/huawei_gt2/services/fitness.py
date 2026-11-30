"""FitnessData 服务（service_id=7）的命令定义。

覆盖命令（协议事实来源见各 CommandSpec docstring）：

- 7/2 用户健康信息（UserInfo / SetUserInfo）；
- 7/3 今日活动汇总（GetTodayTotals / FitnessTotals）；
- 7/21 用户信息查询（GetUserInfo，wiki 标注权限受限，结构待确认）；
- 7/22 真睡眠总开关（TruSleepState）；
- 7/23 心率监控开关（HRMonitorState）；
- 7/10 步数消息计数、7/11 步数分块数据；7/12 睡眠消息计数、7/13 睡眠分段数据。

心率 / 血氧 / 睡眠 / 步数在华为私有协议中大多以「分块 + 位图」上报。本模块实现
今日汇总、用户信息、开关与分块解析框架；压力（service 0x20）与睡眠分期语义见
docs/PROTOCOL_NOTES.md 的已知限制说明。

协议出处（只读理解后自行实现，不逐行翻译）：
- https://github.com/zyv/huawei-lpv2/wiki/Service:-Fitness
- https://github.com/zyv/huawei-lpv2/blob/master/huawei/services/fitness.py（MIT）
- https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/
  freeyourgadget/gadgetbridge/devices/huawei/packets/FitnessData.java（AGPL-3.0，仅参考协议结构）
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum

from ..frames import Packet
from ..tlv import TLV, Command, decode_int, encode_int
from . import TAG_RESULT
from .base import CommandSpec

FITNESS_SERVICE_ID = 7


# ---------------------------------------------------------------------------
# 数据类型（build/parse 结果）
# ---------------------------------------------------------------------------
class Sex(IntEnum):
    """性别（UserInfo tag5：1=男 / 2=女 / 3=未知）。"""

    MALE = 1
    FEMALE = 2
    UNKNOWN = 3


class MotionType(IntEnum):
    """活动类型（今日汇总分块 tag4；出处 huawei-lpv2 Fitness.MotionType）。"""

    WALKING = 1
    RUNNING = 2
    CLIMBING = 3
    CYCLING = 4
    SHALLOW_SLEEP = 6
    DEEP_SLEEP = 7


@dataclass
class UserInfo:
    """用户健康档案（7/2 / 7/21 解析结果）。"""

    height_cm: int | None = None
    weight_kg: int | None = None
    age: int | None = None
    # 生日打包为 year<<16 | month<<8 | day（协议中 year 2B + month 1B + day 1B）
    birthday: int | None = None
    sex: Sex | None = None
    waist_median_cm: int | None = None
    waist_max_cm: int | None = None
    vo2_max: int | None = None
    vo2_time: int | None = None
    precision_weight: int | None = None  # 精度体重，单位 kg*100
    extra: dict[int, bytes] = field(default_factory=dict)  # 未映射 tag 原始值


@dataclass
class HeartRateSample:
    """最近一次心率（时间点 + 心率 bpm）。"""

    time: datetime | None = None
    rate: int | None = None


@dataclass
class ActivityTotals:
    """某一运动类型的今日汇总（分块容器 tag0x83 内的一条记录）。"""

    type: MotionType | None = None
    calories: int | None = None
    steps: int | None = None
    distance: int | None = None
    height: int | None = None
    time_minutes: float | None = None


@dataclass
class TodayTotals:
    """7/3 今日活动汇总（GetTodayTotals）解析结果。"""

    total_calories: int | None = None
    total_steps: int = 0
    total_distance: int = 0
    heart_rate: HeartRateSample | None = None
    activities: list[ActivityTotals] = field(default_factory=list)


@dataclass
class SleepSegment:
    """一个睡眠分段（起始时间戳 + 持续时长 + 阶段类型）。"""

    start_ts: int | None = None
    end_ts: int | None = None
    type: int | None = None


@dataclass
class StepSample:
    """一条步数/活动分块数据（位图解析后的指标）。"""

    timestamp: int | None = None
    steps: int | None = None
    calories: int | None = None
    distance: int | None = None
    heart_rate: int | None = None
    spo2: int | None = None
    resting_heart_rate: int | None = None
    unknown_tags: list[int] = field(default_factory=list)


# ---------------------------------------------------------------------------
# 7/2 设置用户健康信息
# ---------------------------------------------------------------------------
class SetUserInfoCmd(CommandSpec):
    """7/2 用户健康信息（huawei-lpv2 Fitness.SetUserInfo；GB FitnessData.UserInfo.Request）。

    请求：tag1=身高(cm)、tag2=体重(kg)、tag3=年龄（均 1B）；tag4=生日(year 2B + month 1B + day 1B)；
    tag5=性别（1 男 / 2 女 / 3 未知）；tag6=腰围中值、tag7=腰围最大值（1B，按身高比例估算）。
    备注：Gadgetbridge 将 tag6/tag7 用作 BMI 步态/跑步估值，与 huawei-lpv2 语义不同，
    本项目按 huawei-lpv2 语义命名。
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 2
    encrypted = True

    class Tags:
        HEIGHT = 1
        WEIGHT = 2
        AGE = 3
        BIRTHDAY = 4
        SEX = 5
        WAIST_MEDIAN = 6
        WAIST_MAX = 7
        VO2_MAX = 8
        VO2_TIME = 9
        PRECISION_WEIGHT = 11

    @classmethod
    def build_request(
        cls,
        height_cm: int,
        weight_kg: int,
        age: int,
        birthday: int | None = None,
        sex: Sex | None = None,
    ) -> Packet:
        tlvs = [
            TLV(cls.Tags.HEIGHT, encode_int(height_cm, 1)),
            TLV(cls.Tags.WEIGHT, encode_int(weight_kg, 1)),
            TLV(cls.Tags.AGE, encode_int(age, 1)),
        ]
        if birthday is not None:
            tlvs.append(TLV(cls.Tags.BIRTHDAY, _pack_birthday(birthday)))
        if sex is not None:
            tlvs.append(TLV(cls.Tags.SEX, encode_int(int(sex), 1)))
        tlvs.append(TLV(cls.Tags.WAIST_MEDIAN, encode_int(int(height_cm * 0.42), 1)))
        tlvs.append(TLV(cls.Tags.WAIST_MAX, encode_int(int(height_cm * 0.83), 1)))
        return Packet(service_id=cls.service_id, command_id=cls.command_id, command=Command(tlvs))

    @classmethod
    def parse_response(cls, packet: Packet) -> UserInfo:
        return _parse_user_info(packet)


# ---------------------------------------------------------------------------
# 7/21 查询用户信息
# ---------------------------------------------------------------------------
class GetUserInfoCmd(CommandSpec):
    """7/21 用户健康信息查询（huawei-lpv2 wiki 标注 GetUserInfo⁺ 权限受限）。

    响应结构未在公开资料中固定，这里按与 7/2 相同的 tag 语义做宽松解析，
    未识别 tag 进入 UserInfo.extra。[待验证]
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 21
    encrypted = False

    @classmethod
    def build_request(cls) -> Packet:
        # 空 TLV 列表（仅 service/command 两字节）[待验证]
        return cls._empty_packet()

    @classmethod
    def parse_response(cls, packet: Packet) -> UserInfo:
        return _parse_user_info(packet)


def _parse_user_info(packet: Packet) -> UserInfo:
    """按 7/2 tag 语义解析用户信息，未识别 tag 收进 extra。"""
    tags = SetUserInfoCmd.Tags
    info = UserInfo()
    for tlv in packet.command:
        if tlv.tag == TAG_RESULT:
            continue
        value = tlv.value
        if tlv.tag == tags.HEIGHT:
            info.height_cm = decode_int(value)
        elif tlv.tag == tags.WEIGHT:
            info.weight_kg = decode_int(value)
        elif tlv.tag == tags.AGE:
            info.age = decode_int(value)
        elif tlv.tag == tags.BIRTHDAY:
            info.birthday = _unpack_birthday(value)
        elif tlv.tag == tags.SEX:
            info.sex = _sex_or_none(value)
        elif tlv.tag == tags.WAIST_MEDIAN:
            info.waist_median_cm = decode_int(value)
        elif tlv.tag == tags.WAIST_MAX:
            info.waist_max_cm = decode_int(value)
        elif tlv.tag == tags.VO2_MAX:
            info.vo2_max = decode_int(value)
        elif tlv.tag == tags.VO2_TIME:
            info.vo2_time = decode_int(value)
        elif tlv.tag == tags.PRECISION_WEIGHT:
            info.precision_weight = decode_int(value)
        else:
            info.extra[tlv.tag] = value
    return info


def _sex_or_none(value: bytes) -> Sex | None:
    if not value:
        return None
    try:
        return Sex(decode_int(value))
    except ValueError:
        return None


def _pack_birthday(birthday: int) -> bytes:
    """生日打包：year(2B) + month(1B) + day(1B)。"""
    return encode_int(birthday >> 16, 2) + encode_int((birthday >> 8) & 0xFF, 1) + encode_int(birthday & 0xFF, 1)


def _unpack_birthday(value: bytes) -> int:
    """生日解包：year<<16 | month<<8 | day。"""
    raw = bytes(value)
    year = int.from_bytes(raw[0:2], "big") if len(raw) >= 2 else 0
    month = int.from_bytes(raw[2:3], "big") if len(raw) >= 3 else 0
    day = int.from_bytes(raw[3:4], "big") if len(raw) >= 4 else 0
    return (year << 16) | (month << 8) | day


# ---------------------------------------------------------------------------
# 7/3 今日活动汇总
# ---------------------------------------------------------------------------
class GetTodayTotalsCmd(CommandSpec):
    """7/3 今日活动汇总（huawei-lpv2 Fitness.GetTodayTotals；GB FitnessTotals）。

    请求：tag1 空值。
    响应：嵌套 tag0x81；其中 tag2 = 总卡路里（GB 注释：实际单位为千卡）、
    tag9 = 最近心率（4B 时间戳 + 1B 心率 bpm）、tag5 = 步数、tag7 = 距离；
    tag0x83 为各运动类型分段明细（tag4=类型、tag5=步数、tag6=卡路里、tag7=距离、
    tag8=时长分钟、tag10=身高）。
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 3
    encrypted = True

    class Tags:
        REQUEST = 1
        TOTAL_CALORIES = 2
        MOTION_TYPE = 4
        STEPS = 5
        CALORIES = 6
        DISTANCE = 7
        TIME = 8
        HEART_RATE = 9
        HEIGHT = 10
        RESPONSE = 0x81  # 129：响应嵌套容器
        ACTIVITY = 0x83  # 131：按运动类型的分块明细

    @classmethod
    def build_request(cls) -> Packet:
        return cls._empty_packet(cls.Tags.REQUEST)

    @classmethod
    def parse_response(cls, packet: Packet) -> TodayTotals:
        container = packet.command.get(cls.Tags.RESPONSE)
        if container is None:
            raise ValueError("7/3 响应缺少嵌套容器 tag 0x81")
        result = TodayTotals()
        activities: list[ActivityTotals] = []
        for tlv in container.nested():
            if tlv.tag == TAG_RESULT:
                continue
            if tlv.tag == cls.Tags.ACTIVITY:
                activities.append(cls._parse_activity(tlv))
            elif tlv.tag == cls.Tags.TOTAL_CALORIES:
                result.total_calories = decode_int(tlv.value)
            elif tlv.tag == cls.Tags.STEPS:
                result.total_steps = decode_int(tlv.value)
            elif tlv.tag == cls.Tags.DISTANCE:
                result.total_distance = decode_int(tlv.value)
            elif tlv.tag == cls.Tags.HEART_RATE:
                result.heart_rate = _parse_heart_rate(tlv.value)
        result.activities = activities
        return result

    @classmethod
    def _parse_activity(cls, tlv: TLV) -> ActivityTotals:
        tags = cls.Tags
        raw = {t.tag: t.value for t in tlv.nested()}
        activity = ActivityTotals()
        if tags.MOTION_TYPE in raw:
            try:
                activity.type = MotionType(decode_int(raw[tags.MOTION_TYPE]))
            except ValueError:
                activity.type = None
        if tags.CALORIES in raw:
            activity.calories = decode_int(raw[tags.CALORIES])
        if tags.STEPS in raw:
            activity.steps = decode_int(raw[tags.STEPS])
        if tags.DISTANCE in raw:
            activity.distance = decode_int(raw[tags.DISTANCE])
        if tags.HEIGHT in raw:
            activity.height = decode_int(raw[tags.HEIGHT])
        if tags.TIME in raw:
            activity.time_minutes = float(decode_int(raw[tags.TIME]))
        return activity


def _parse_heart_rate(value: bytes) -> HeartRateSample:
    """心率 tag9：4B 秒级时间戳 + 1B bpm。"""
    raw = bytes(value)
    timestamp = int.from_bytes(raw[:4], "big") if len(raw) >= 4 else None
    rate = raw[4] if len(raw) >= 5 else None
    return HeartRateSample(
        time=datetime.fromtimestamp(timestamp) if timestamp is not None else None,
        rate=rate,
    )


# ---------------------------------------------------------------------------
# 7/22 真睡眠开关 / 7/23 心率监控开关
# ---------------------------------------------------------------------------
class TruSleepCmd(CommandSpec):
    """7/22 真睡眠状态（huawei-lpv2 Fitness.TruSleepState；GB FitnessData.TruSleep）。

    tag1：0 关闭 / 1 开启（开启后设备按睡眠阶段统计）。
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 22
    encrypted = True

    class Tags:
        STATE = 1

    @classmethod
    def build_request(cls, enabled: bool) -> Packet:
        return _state_packet(cls.service_id, cls.command_id, cls.Tags.STATE, enabled)

    @classmethod
    def parse_response(cls, packet: Packet) -> bool | None:
        tlv = packet.command.find(cls.Tags.STATE)
        return decode_int(tlv.value) != 0 if tlv is not None else None


class HeartRateMonitorCmd(CommandSpec):
    """7/23 心率监控状态（huawei-lpv2 Fitness.HRMonitorState；GB EnableAutomaticHeartrate 等）。

    tag1：0 关闭 / 1 开启。
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 23
    encrypted = True

    class Tags:
        STATE = 1

    @classmethod
    def build_request(cls, enabled: bool) -> Packet:
        return _state_packet(cls.service_id, cls.command_id, cls.Tags.STATE, enabled)

    @classmethod
    def parse_response(cls, packet: Packet) -> bool | None:
        tlv = packet.command.find(cls.Tags.STATE)
        return decode_int(tlv.value) != 0 if tlv is not None else None


def _state_packet(service_id: int, command_id: int, tag: int, enabled: bool) -> Packet:
    return Packet(
        service_id=service_id,
        command_id=command_id,
        command=Command([TLV(tag, encode_int(int(enabled), 1))]),
    )


# ---------------------------------------------------------------------------
# 7/10 步数消息计数 / 7/12 睡眠消息计数
# ---------------------------------------------------------------------------
class _MessageCountCmd(CommandSpec):
    """消息计数命令骨架（7/10 步数、7/12 睡眠共用）。

    请求：嵌套 tag0x81 → tag3=start / tag4=end（4B 秒级时间戳，可缺省）；
    响应：嵌套 tag0x81 → tag2=count。
    """

    class Tags:
        START = 3
        END = 4
        RESPONSE = 0x81  # 129
        COUNT = 2

    @classmethod
    def build_request(cls, start: int | None = None, end: int | None = None) -> Packet:
        container = Command()
        if start is not None:
            container.append(TLV(cls.Tags.START, encode_int(start, 4)))
        if end is not None:
            container.append(TLV(cls.Tags.END, encode_int(end, 4)))
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.RESPONSE, container.encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> int:
        container = packet.command.get(cls.Tags.RESPONSE)
        if container is None:
            raise ValueError("消息计数响应缺少嵌套容器 tag 0x81")
        for tlv in container.nested():
            if tlv.tag == TAG_RESULT:
                continue
            if tlv.tag == cls.Tags.COUNT:
                return decode_int(tlv.value)
        raise ValueError("消息计数响应缺少 count TLV")


class StepCountCmd(_MessageCountCmd):
    """7/10 步数消息计数（GB FitnessData.MessageCount.stepId=0x0A）。"""

    service_id = FITNESS_SERVICE_ID
    command_id = 10
    encrypted = True


class SleepCountCmd(_MessageCountCmd):
    """7/12 睡眠消息计数（GB FitnessData.MessageCount.sleepId=0x0C）。"""

    service_id = FITNESS_SERVICE_ID
    command_id = 12
    encrypted = True


# ---------------------------------------------------------------------------
# 7/11 步数分块数据 / 7/13 睡眠分段数据
# ---------------------------------------------------------------------------
class StepDataCmd(CommandSpec):
    """7/11 步数（运动指标）分块数据（GB FitnessData.MessageData.stepId=0x0B）。

    请求：嵌套 tag0x81 → tag2=count（第几块）。
    响应：嵌套 tag0x81 → tag2=number、tag3=基准时间戳（4B）、
    tag0x84 起为多个分块（tag5=时间偏移分钟、tag6=位图数据）。

    位图数据解析（GB FitnessData.MessageData.StepResponse.parseData）：
    首字节为 bitmap1，若其最高位（0x80）置位则再读 1 字节 bitmap2；
    bitmap1 位值即 tag：0x02 步数、0x04 卡路里、0x08 距离、0x40 心率（其它位为 2B 未识别量）；
    bitmap2 位值：0x01 血氧、0x02 静息心率。
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 11
    encrypted = True

    class Tags:
        RESPONSE = 0x81  # 129
        DATA_NUMBER = 2
        TIMESTAMP = 3
        BLOCKS = 0x84  # 132
        BLOCK_OFFSET = 5
        BLOCK_DATA = 6

    @classmethod
    def build_request(cls, count: int) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command(
                [TLV(cls.Tags.RESPONSE, Command([TLV(cls.Tags.DATA_NUMBER, encode_int(count, 2))]).encode())]
            ),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> list[StepSample]:
        container = packet.command.get(cls.Tags.RESPONSE)
        if container is None:
            raise ValueError("步数数据响应缺少嵌套容器 tag 0x81")
        base_ts = 0
        blocks: list[TLV] = []
        for tlv in container.nested():
            if tlv.tag == cls.Tags.TIMESTAMP:
                base_ts = decode_int(tlv.value)
            elif tlv.tag == cls.Tags.BLOCKS:
                blocks.append(tlv)
        samples: list[StepSample] = []
        for block in blocks:
            sub = {tlv.tag: tlv.value for tlv in block.nested()}
            raw_offset = sub.get(cls.Tags.BLOCK_OFFSET, b"\x00")
            offset = raw_offset[0] if raw_offset else 0
            sample = StepSample(timestamp=base_ts + 60 * offset)
            _parse_step_bitmap(sub.get(cls.Tags.BLOCK_DATA, b""), sample)
            samples.append(sample)
        return samples


class SleepDataCmd(CommandSpec):
    """7/13 睡眠分段数据（GB FitnessData.MessageData.sleepId=0x0D）。

    请求：嵌套 tag0x81 → tag2=count（第几块）。
    响应：嵌套 tag0x81 → tag2=number、tag0x83 起为多个分段
    （tag4=阶段类型、tag5=时间信息：4B 起始时间戳 + 2B 持续分钟）。

    阶段类型取值未在公开资料中给出（TruSleep 分期），这里原样保留为整数。
    """

    service_id = FITNESS_SERVICE_ID
    command_id = 13
    encrypted = True

    class Tags:
        RESPONSE = 0x81  # 129
        NUMBER = 2
        SEGMENTS = 0x83  # 131
        SEGMENT_TYPE = 4
        SEGMENT_TIME = 5

    @classmethod
    def build_request(cls, count: int) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.RESPONSE, Command([TLV(cls.Tags.NUMBER, encode_int(count, 2))]).encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> list[SleepSegment]:
        container = packet.command.get(cls.Tags.RESPONSE)
        if container is None:
            raise ValueError("睡眠数据响应缺少嵌套容器 tag 0x81")
        segments: list[SleepSegment] = []
        for tlv in container.nested():
            if tlv.tag != cls.Tags.SEGMENTS:
                continue
            sub = {t.tag: t.value for t in tlv.nested()}
            segment = SleepSegment()
            if cls.Tags.SEGMENT_TYPE in sub:
                segment.type = decode_int(sub[cls.Tags.SEGMENT_TYPE])
            raw_time = sub.get(cls.Tags.SEGMENT_TIME, b"")
            if len(raw_time) >= 4:
                segment.start_ts = int.from_bytes(raw_time[:4], "big")
                if len(raw_time) >= 6:
                    duration_min = int.from_bytes(raw_time[4:6], "big")
                    segment.end_ts = segment.start_ts + duration_min * 60
            segments.append(segment)
        return segments


def _parse_step_bitmap(data: bytes, sample: StepSample) -> None:
    """解析步数分块的位图负载（就地填充 sample）。"""
    raw = bytes(data)
    if not raw:
        return
    bitmap1 = raw[0]
    index = 1
    bitmap2 = 0
    if bitmap1 & 0x80:
        if len(raw) <= index:
            return
        bitmap2 = raw[index]
        index += 1
    index = _apply_bitmap(bitmap1, raw, index, sample, single_byte_bits=(0x20, 0x40))
    if bitmap2:
        _apply_bitmap(bitmap2, raw, index, sample, single_byte_bits=None, secondary=True)


def _apply_bitmap(
    bitmap: int,
    raw: bytes,
    index: int,
    sample: StepSample,
    single_byte_bits: tuple[int, ...] | None,
    secondary: bool = False,
) -> int:
    """按位图逐位读取数值并映射到 sample，返回新的游标位置。"""
    for bit in (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40):
        if not bitmap & bit:
            continue
        width = 1 if (single_byte_bits is None or bit in single_byte_bits) else 2
        if len(raw) - index < width:
            return index
        value = int.from_bytes(raw[index : index + width], "big")
        index += width
        if secondary:
            if bit == 0x01:
                sample.spo2 = value
            elif bit == 0x02:
                sample.resting_heart_rate = value
            else:
                sample.unknown_tags.append(bit)
        elif bit == 0x02:
            sample.steps = value
        elif bit == 0x04:
            sample.calories = value
        elif bit == 0x08:
            sample.distance = value
        elif bit == 0x40:
            sample.heart_rate = value
        else:
            sample.unknown_tags.append(bit)
    return index


__all__ = [
    "FITNESS_SERVICE_ID",
    "ActivityTotals",
    "GetTodayTotalsCmd",
    "GetUserInfoCmd",
    "HeartRateMonitorCmd",
    "HeartRateSample",
    "MotionType",
    "Sex",
    "SetUserInfoCmd",
    "SleepCountCmd",
    "SleepDataCmd",
    "SleepSegment",
    "StepCountCmd",
    "StepDataCmd",
    "StepSample",
    "TodayTotals",
    "TruSleepCmd",
    "UserInfo",
]
