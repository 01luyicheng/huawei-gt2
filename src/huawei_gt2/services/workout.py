"""Workout（运动记录）解析框架（service_id=0x17=23）。

覆盖命令（协议事实来源见各 CommandSpec docstring）：

- 23/7 运动计数（WorkoutCount）；
- 23/8 运动汇总（WorkoutTotals：时间、卡路里、距离、步数、心率峰值等）；
- 23/10 运动分块明细（WorkoutData：时点序心率/速度/配速/海拔等，带位图）。

运动的 GPS/心率原始文件按文件传输服务 0x0A / 0x2C 下发（体积大、分块传输），
本模块只提供「读取/解析框架」，文件分块传输与原始文件重组标注 TODO。

协议出处（只读理解后自行实现，不逐行翻译）：
- https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/
  freeyourgadget/gadgetbridge/devices/huawei/packets/Workout.java（AGPL-3.0，仅参考协议结构）
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..frames import Packet
from ..tlv import TLV, Command, decode_int, encode_int
from .base import CommandSpec

WORKOUT_SERVICE_ID = 0x17  # 23：运动服务

# 协议响应可能携带错误标签（0x7f），值为错误码
TAG_ERROR = 0x7F


# ---------------------------------------------------------------------------
# 数据类型（build/parse 结果）
# ---------------------------------------------------------------------------
@dataclass
class WorkoutSummary:
    """一条运动记录的概览（23/7 响应中的单条条目）。"""

    number: int = 0
    data_count: int = 0
    pace_count: int = 0
    segments_count: int = 0
    spO2_count: int = 0
    sections_count: int = 0
    trajectories_data: int = 0
    diving_data: int = 0
    raw: bytes = b""


@dataclass
class WorkoutCount:
    """23/7 运动计数响应解析结果。"""

    count: int = 0
    items: list[WorkoutSummary] = field(default_factory=list)
    error: int | None = None


@dataclass
class WorkoutTotals:
    """23/8 运动汇总响应解析结果。"""

    number: int = 0
    status: int | None = None
    start_time: int | None = None
    end_time: int | None = None
    calories: int | None = None
    distance: int | None = None
    step_count: int | None = None
    total_time: int | None = None
    duration: int | None = None
    type: int | None = None
    strokes: int | None = None
    avg_stroke_rate: int | None = None
    pool_length: int | None = None
    laps: int | None = None
    avg_swolf: int | None = None
    elevation_gain: int | None = None
    elevation_loss: int | None = None
    max_altitude: int | None = None
    min_altitude: int | None = None
    workout_load: int = 0
    workout_aerobic_effect: int = 0
    workout_anaerobic_effect: int | None = None
    recovery_time: int = 0
    min_heart_rate_peak: int | None = None
    max_heart_rate_peak: int | None = None
    swim_type: int | None = None
    max_met: int | None = None
    hr_zone_type: int | None = None
    training_points: int | None = None
    error: int | None = None


@dataclass
class WorkoutHeader:
    """23/10 运动分块数据的固定头部（14 字节）。"""

    workout_number: int = 0
    data_number: int = 0
    timestamp: int = 0
    interval: int = 0
    data_count: int = 0
    data_length: int = 0
    bitmap: int = 0


@dataclass
class WorkoutSample:
    """单条运动数据点（按位图解析出的指标；内部扩展位图保留原始字节）。"""

    timestamp: int = 0
    heart_rate: int | None = None
    speed: int | None = None
    step_rate: int | None = None
    swolf: int | None = None
    stroke_rate: int | None = None
    altitude: int | None = None
    calories: int | None = None
    frequency: int | None = None
    cycling_power: int | None = None
    inner_data: bytes = b""  # 位图 bit6：扩展数据（踏频/触地时间等），解析细节标注 TODO
    unknown_data: bytes = b""


@dataclass
class WorkoutData:
    """23/10 运动分块数据解析结果。"""

    header: WorkoutHeader = field(default_factory=WorkoutHeader)
    samples: list[WorkoutSample] = field(default_factory=list)
    raw_header: bytes = b""
    raw_data: bytes = b""
    inner_data_length: int = 0
    inner_bitmap: int = 0
    error: int | None = None


# ---------------------------------------------------------------------------
# 23/7 运动计数
# ---------------------------------------------------------------------------
class WorkoutCountCmd(CommandSpec):
    """23/7 运动计数（GB Workout.WorkoutCount）。

    请求：嵌套 tag0x81 → tag3=start / tag4=end（4B 秒级时间戳区间）。
    响应：嵌套 tag0x81 → tag2=count、tag0x85 起为单条条目
    （tag6=number、tag7=dataCount、tag8=paceCount、tag9=segmentsCount、
    tag0x0c=spO2Count、tag0x0d=sectionsCount、tag0x0e=trajectoriesData、tag0x0f=divingData）。
    """

    service_id = WORKOUT_SERVICE_ID
    command_id = 7
    encrypted = True

    class Tags:
        CONTAINER = 0x81  # 129
        START = 3
        END = 4
        COUNT = 2
        ENTRIES = 0x85  # 133
        NUMBER = 6
        DATA_COUNT = 7
        PACE_COUNT = 8
        SEGMENTS_COUNT = 9
        SPO2_COUNT = 0x0C
        SECTIONS_COUNT = 0x0D
        TRAJECTORIES_DATA = 0x0E
        DIVING_DATA = 0x0F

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
            command=Command([TLV(cls.Tags.CONTAINER, container.encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> WorkoutCount:
        container = packet.command.get(cls.Tags.CONTAINER)
        if container is None:
            raise ValueError("运动计数响应缺少嵌套容器 tag 0x81")
        result = WorkoutCount()
        entries: list[TLV] = []
        for tlv in container.nested():
            if tlv.tag == TAG_ERROR:
                result.error = decode_int(tlv.value)
                continue
            if tlv.tag == cls.Tags.COUNT:
                result.count = decode_int(tlv.value)
            elif tlv.tag == cls.Tags.ENTRIES:
                entries.append(tlv)
        result.items = [cls._parse_summary(e) for e in entries]
        return result

    @staticmethod
    def _parse_summary(tlv: TLV) -> WorkoutSummary:
        tags = WorkoutCountCmd.Tags
        raw = {t.tag: t.value for t in tlv.nested()}
        summary = WorkoutSummary()
        if tags.NUMBER in raw:
            summary.number = decode_int(raw[tags.NUMBER])
        if tags.DATA_COUNT in raw:
            summary.data_count = decode_int(raw[tags.DATA_COUNT])
        if tags.PACE_COUNT in raw:
            summary.pace_count = decode_int(raw[tags.PACE_COUNT])
        if tags.SEGMENTS_COUNT in raw:
            summary.segments_count = decode_int(raw[tags.SEGMENTS_COUNT])
        if tags.SPO2_COUNT in raw:
            summary.spO2_count = decode_int(raw[tags.SPO2_COUNT])
        if tags.SECTIONS_COUNT in raw:
            summary.sections_count = decode_int(raw[tags.SECTIONS_COUNT])
        if tags.TRAJECTORIES_DATA in raw:
            summary.trajectories_data = decode_int(raw[tags.TRAJECTORIES_DATA])
        if tags.DIVING_DATA in raw:
            summary.diving_data = decode_int(raw[tags.DIVING_DATA])
        summary.raw = tlv.encode()
        return summary


# ---------------------------------------------------------------------------
# 23/8 运动汇总
# ---------------------------------------------------------------------------
class WorkoutTotalsCmd(CommandSpec):
    """23/8 运动汇总（GB Workout.WorkoutTotals）。

    请求：嵌套 tag0x81 → tag2=运动编号（short）。
    响应：嵌套 tag0x81，出错时含 tag0x7f = 错误码。
    """

    service_id = WORKOUT_SERVICE_ID
    command_id = 8
    encrypted = True

    class Tags:
        CONTAINER = 0x81
        NUMBER = 2
        STATUS = 3
        START_TIME = 4
        END_TIME = 5
        CALORIES = 6
        DISTANCE = 7
        STEP_COUNT = 8
        TOTAL_TIME = 9
        ELEVATION_GAIN = 0x0B
        HR_DATA = 0x0C  # 2B：min/max 心率峰值
        WORKOUT_LOAD = 0x0D
        WORKOUT_AEROBIC = 0x0E
        MAX_MET = 0x10
        RECOVERY_TIME = 0x11
        DURATION = 0x12
        TYPE = 0x14
        SWIM_TYPE = 0x15
        STROKES = 0x16
        AVG_STROKE_RATE = 0x17
        POOL_LENGTH = 0x18
        LAPS = 0x19
        AVG_SWOLF = 0x1A
        ELEVATION_LOSS = 0x1B
        MAX_ALTITUDE = 0x1C
        MIN_ALTITUDE = 0x1D
        ANAEROBIC_EFFECT = 0x20
        HR_ZONE_TYPE = 0x24
        TRAINING_POINTS = 0x63

    @classmethod
    def build_request(cls, number: int) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.CONTAINER, TLV(cls.Tags.NUMBER, encode_int(number, 2)).encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> WorkoutTotals:
        container = packet.command.get(cls.Tags.CONTAINER)
        if container is None:
            raise ValueError("运动汇总响应缺少嵌套容器 tag 0x81")
        tags = cls.Tags
        raw = {t.tag: t.value for t in container.nested()}
        result = WorkoutTotals()
        if TAG_ERROR in raw:
            result.error = decode_int(raw[TAG_ERROR])
            return result
        result.number = _int_or_none(raw.get(tags.NUMBER)) or 0
        result.status = _u8_or_none(raw.get(tags.STATUS))
        result.start_time = _int_or_none(raw.get(tags.START_TIME))
        result.end_time = _int_or_none(raw.get(tags.END_TIME))
        result.calories = _int_or_none(raw.get(tags.CALORIES))
        result.distance = _int_or_none(raw.get(tags.DISTANCE))
        result.step_count = _int_or_none(raw.get(tags.STEP_COUNT))
        result.total_time = _int_or_none(raw.get(tags.TOTAL_TIME))
        result.duration = _int_or_none(raw.get(tags.DURATION))
        result.type = _u8_or_none(raw.get(tags.TYPE))
        result.swim_type = _u8_or_none(raw.get(tags.SWIM_TYPE))
        result.strokes = _int_or_none(raw.get(tags.STROKES))
        result.avg_stroke_rate = _int_or_none(raw.get(tags.AVG_STROKE_RATE))
        result.pool_length = _int_or_none(raw.get(tags.POOL_LENGTH))
        result.laps = _int_or_none(raw.get(tags.LAPS))
        result.avg_swolf = _int_or_none(raw.get(tags.AVG_SWOLF))
        result.elevation_gain = _int_or_none(raw.get(tags.ELEVATION_GAIN))
        result.elevation_loss = _int_or_none(raw.get(tags.ELEVATION_LOSS))
        result.max_altitude = _int_or_none(raw.get(tags.MAX_ALTITUDE))
        result.min_altitude = _int_or_none(raw.get(tags.MIN_ALTITUDE))
        result.workout_load = _int_or_none(raw.get(tags.WORKOUT_LOAD)) or 0
        result.workout_aerobic_effect = _int_or_none(raw.get(tags.WORKOUT_AEROBIC)) or 0
        result.workout_anaerobic_effect = _u8_or_none(raw.get(tags.ANAEROBIC_EFFECT))
        result.recovery_time = _int_or_none(raw.get(tags.RECOVERY_TIME)) or 0
        result.max_met = _int_or_none(raw.get(tags.MAX_MET))
        result.hr_zone_type = _u8_or_none(raw.get(tags.HR_ZONE_TYPE))
        result.training_points = _int_or_none(raw.get(tags.TRAINING_POINTS))
        if tags.HR_DATA in raw:
            hr = raw[tags.HR_DATA]
            if len(hr) >= 1:
                result.min_heart_rate_peak = hr[0]
            if len(hr) >= 2:
                result.max_heart_rate_peak = hr[1]
        return result


# ---------------------------------------------------------------------------
# 23/10 运动分块数据
# ---------------------------------------------------------------------------
class WorkoutDataCmd(CommandSpec):
    """23/10 运动分块数据（GB Workout.WorkoutData）。

    请求：嵌套 tag0x81 → tag2=运动编号、tag3=数据块编号（均 short）。
    响应：嵌套 tag0x81 → tag2=number、tag3=dataNumber、tag4=rawHeader(14B)、
    tag5=rawData、tag8=innerDataLength、tag9=innerBitmap。

    头部（14B）：workoutNumber(2) + dataNumber(2) + timestamp(4) + interval(1) +
    dataCount(2) + dataLength(1) + bitmap(2)。
    位图（per data point，bit 0..9）：0x01 心率(1B)、0x02 速度(2B)、0x03 步频(1B)、
    0x04 swolf(2B)、0x05 每步频率(2B)、0x06 海拔(4B)、0x07 内部数据、0x08 卡路里(2B)、
    0x09 频率(2B)、0x0A 功率(2B)。内部数据（bit6）的细字段解析标注 TODO。
    """

    service_id = WORKOUT_SERVICE_ID
    command_id = 10
    encrypted = True

    class Tags:
        CONTAINER = 0x81
        NUMBER = 2
        DATA_NUMBER = 3
        RAW_HEADER = 4
        RAW_DATA = 5
        INNER_DATA_LENGTH = 8
        INNER_BITMAP = 9

    # 每个位图 bit 对应的载荷长度（位 0..9）：bit6（内部数据）长度可变
    _BITMAP_LENGTHS = (1, 2, 1, 2, 2, 4, -1, 2, 2, 2)

    @classmethod
    def build_request(cls, workout_number: int, data_number: int) -> Packet:
        inner = Command(
            [
                TLV(cls.Tags.NUMBER, encode_int(workout_number, 2)),
                TLV(cls.Tags.DATA_NUMBER, encode_int(data_number, 2)),
            ]
        )
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.CONTAINER, inner.encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> WorkoutData:
        container = packet.command.get(cls.Tags.CONTAINER)
        if container is None:
            raise ValueError("运动分块数据响应缺少嵌套容器 tag 0x81")
        tags = cls.Tags
        raw = {t.tag: t.value for t in container.nested()}
        result = WorkoutData()
        if TAG_ERROR in raw:
            result.error = decode_int(raw[TAG_ERROR])
            return result
        result.raw_header = raw.get(tags.RAW_HEADER, b"")
        result.raw_data = raw.get(tags.RAW_DATA, b"")
        result.inner_data_length = _int_or_none(raw.get(tags.INNER_DATA_LENGTH)) or 0
        result.inner_bitmap = _int_or_none(raw.get(tags.INNER_BITMAP)) or 0
        if len(result.raw_header) != 14:
            raise ValueError(f"运动数据头部长度异常: {len(result.raw_header)}（期望 14 字节）")
        buf = _Cursor(result.raw_header)
        header = WorkoutHeader()
        header.workout_number = buf.u16()
        header.data_number = buf.u16()
        header.timestamp = buf.u32()
        header.interval = buf.u8()
        header.data_count = buf.u16()
        header.data_length = buf.u8()
        header.bitmap = buf.u16()
        result.header = header
        result.samples = cls._parse_samples(result.raw_data, header, result.inner_data_length)
        return result

    @classmethod
    def _parse_samples(cls, raw_data: bytes, header: WorkoutHeader, inner_data_length: int) -> list[WorkoutSample]:
        """按位图逐条解析数据点；内部扩展位图保留原始字节并标注 TODO。"""
        lengths = cls._BITMAP_LENGTHS
        bitmap = header.bitmap
        samples: list[WorkoutSample] = []
        buf = _Cursor(raw_data)
        for i in range(header.data_count):
            sample = WorkoutSample(timestamp=header.timestamp + header.interval * i)
            for bit in range(len(lengths)):
                if not bitmap & (1 << bit):
                    continue
                if bit == 6:
                    # TODO：解析内部位图（踏频/步长/触地时间/摆角/前后掌着地/内翻角/
                    #       hangTime/impactHangRate/rideCadence/ap/vo/gtb/vr/ceiling/temp/
                    #       spo2/cns 等），详见 Workout.java 的 innerBitmapLengths
                    sample.inner_data = buf.take(inner_data_length) if inner_data_length > 0 else b""
                    continue
                width = lengths[bit]
                if buf.remaining() < width:
                    break
                value = int.from_bytes(buf.take(width), "big")
                if bit == 0:
                    sample.heart_rate = value
                elif bit == 1:
                    sample.speed = value
                elif bit == 2:
                    sample.step_rate = value
                elif bit == 3:
                    sample.swolf = value
                elif bit == 4:
                    sample.stroke_rate = value
                elif bit == 5:
                    sample.altitude = value
                elif bit == 7:
                    sample.calories = value
                elif bit == 8:
                    sample.frequency = value
                elif bit == 9:
                    sample.cycling_power = value
                else:
                    sample.unknown_data += buf.take(width)
            samples.append(sample)
        return samples


# ---------------------------------------------------------------------------
# 小工具
# ---------------------------------------------------------------------------
def _int_or_none(value: bytes | None) -> int | None:
    """字节串 -> 大端整数（None/空 -> None）。"""
    if not value:
        return None
    return decode_int(value)


def _u8_or_none(value: bytes | None) -> int | None:
    """1 字节 -> 整数（None/空 -> None）。"""
    if not value:
        return None
    return int.from_bytes(value[:1], "big")


class _Cursor:
    """简单的顺序游标，用于按序读取定长整数字段。"""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self._pos = 0

    def remaining(self) -> int:
        return len(self._data) - self._pos

    def take(self, n: int) -> bytes:
        if self._pos + n > len(self._data):
            raise ValueError(f"缓冲区不足：需要 {n} 字节，剩余 {self.remaining()}")
        chunk = self._data[self._pos : self._pos + n]
        self._pos += n
        return chunk

    def u8(self) -> int:
        return int.from_bytes(self.take(1), "big")

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")


__all__ = [
    "WORKOUT_SERVICE_ID",
    "WorkoutCount",
    "WorkoutCountCmd",
    "WorkoutData",
    "WorkoutDataCmd",
    "WorkoutHeader",
    "WorkoutSample",
    "WorkoutSummary",
    "WorkoutTotals",
    "WorkoutTotalsCmd",
]
