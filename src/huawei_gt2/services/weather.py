"""Weather 服务（service_id=15）的命令定义。

覆盖命令（Gadgetbridge Weather.java / SendWeather*Request / HuaweiWeatherManager）：

- 15/9 WeatherStart            启动天气推送链
- 15/5 WeatherUnit             温度单位（摄氏/华氏）
- 15/2 WeatherSupport          基础能力位（天气/风/PM2.5/温度/地点名/当前温度/单位/AQI）
- 15/6 WeatherExtendedSupport  扩展能力位（时间/数据源/天气图标/逐小时预报）
- 15/10 WeatherSunMoonSupport  日出日落/月相能力位
- 15/1 CurrentWeather          当前天气（推送数据）
- 15/8 WeatherForecastData     逐小时 + 每日预报（请求可能分片）
- 15/4 WeatherDevice           设备状态确认
- 15/7 WeatherErrorSimple      简单错误上报
- 15/12 WeatherErrorExtended   扩展错误上报

协议事实来源（Gadgetbridge，AGPL-3.0，仅阅读理解，未逐行翻译）：

- https://codeberg.org/Freeyourgadget/Gadgetbridge/raw/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/packets/Weather.java
- https://codeberg.org/Freeyourgadget/Gadgetbridge/raw/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/service/devices/huawei/requests/SendWeather*.java
- https://codeberg.org/Freeyourgadget/Gadgetbridge/raw/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/service/devices/huawei/HuaweiWeatherManager.java

标注 [真机验证] 的行为尚未在真机上确认。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum

from ..frames import Packet
from ..tlv import TLV, Command, decode_int, encode_int
from .base import CommandSpec

# 天气服务的 service_id（Gadgetbridge Weather.id = 0x0f）
WEATHER_SERVICE_ID = 0x0F

# WeatherStart 响应成功码（Gadgetbridge 判定 0x000186A0 / 0x000186A3 为成功）
WEATHER_START_SUCCESS_CODES = (0x000186A0, 0x000186A3)

# WeatherDeviceRequest 的默认状态值（Gadgetbridge HuaweiConstants.RESULT_SUCCESS_INT）
RESULT_SUCCESS_INT = 0x000186A0


class WeatherIcon(IntEnum):
    """手表天气图标枚举（Gadgetbridge Weather.WeatherIcon → 字节值）。"""

    SUNNY = 0x00
    CLOUDY = 0x01
    OVERCAST = 0x02
    SHOWERS = 0x03
    THUNDERSTORMS = 0x04
    THUNDER_AND_HAIL = 0x05
    SLEET = 0x06
    LIGHT_RAIN = 0x07
    RAIN = 0x08
    HEAVY_RAIN = 0x09
    RAIN_STORM = 0x0A
    HEAVY_RAIN_STORMS = 0x0B
    SEVERE_RAIN_STORMS = 0x0C
    SNOW_FLURRIES = 0x0D
    LIGHT_SNOW = 0x0E
    SNOW = 0x0F
    HEAVY_SNOW = 0x10
    SNOWSTORMS = 0x11
    FOG = 0x12
    FREEZING_RAIN = 0x13
    DUST_STORM = 0x14
    LIGHT_TO_MODERATE_RAIN = 0x15
    MODERATE_TO_HEAVY_RAIN = 0x16
    HEAVY_TO_SEVERE_RAIN = 0x17
    HEAVY_TO_TORRENTIAL_RAIN = 0x18
    SEVERE_TO_TORRENTIAL_RAIN = 0x19
    LIGHT_TO_MODERATE_SNOW = 0x1A
    MODERATE_TO_HEAVY_SNOW = 0x1B
    HEAVY_SNOW_TO_BLIZZARD = 0x1C
    DUST = 0x1D
    SAND = 0x1E
    SANDSTORMS = 0x1F
    FREEZING = 0x20
    HOT = 0x21
    COLD = 0x22
    WINDY = 0x23
    HAZY = 0x35
    UNKNOWN = 0x63


class MoonPhase(IntEnum):
    """月相枚举（Gadgetbridge Weather.MoonPhase → 字节值 1..8）。"""

    NEW_MOON = 1
    WAXING_CRESCENT = 2
    FIRST_QUARTER = 3
    WAXING_GIBBOUS = 4
    FULL_MOON = 5
    WANING_GIBBOUS = 6
    THIRD_QUARTER = 7
    WANING_CRESCENT = 8


class TemperatureFormat(IntEnum):
    """温度单位（Gadgetbridge Weather.HuaweiTemperatureFormat）。"""

    CELSIUS = 0
    FAHRENHEIT = 1


class WeatherErrorCode(IntEnum):
    """天气错误码（Gadgetbridge Weather.ErrorCode）。"""

    NETWORK_ERROR = 0
    GPS_PERMISSION_ERROR = 1
    WEATHER_DISABLED = 2


# ---------------------------------------------------------------------------
# 通用转换辅助
# ---------------------------------------------------------------------------
def wind_direction_to_code(degrees: int) -> int:
    """把气象角度转换为协议风向编码（Gadgetbridge Weather.convertWindDirection）。

    返回 0 = 无风，1..8 = NE/E/SE/S/SW/W/NW/N 八方位。
    """
    if degrees < 0 or degrees > 360:
        return 0
    value = int(degrees / 45.0 + 0.5) % 8
    return 8 if value == 0 else value


def wind_speed_to_beaufort(speed_kmh: float) -> int:
    """km/h 风速转换为蒲福风级（0..12），与 Gadgetbridge windSpeedAsBeaufort 语义一致。"""
    thresholds = (1, 5, 11, 19, 28, 38, 49, 61, 74, 88, 102, 117)
    for index, threshold in enumerate(thresholds):
        if speed_kmh < threshold:
            return index
    return 12


def degrees_to_moon_phase(degrees: int) -> MoonPhase | None:
    """月相角度（0..360）转换为 MoonPhase（Gadgetbridge Weather.degreesToMoonPhase）。"""
    leeway = 6
    if degrees < 0 or degrees > 360:
        return None
    if degrees >= 360 - leeway or degrees <= leeway:
        return MoonPhase.NEW_MOON
    if degrees < 90:
        return MoonPhase.WAXING_CRESCENT
    if degrees <= 90 + leeway:
        return MoonPhase.FIRST_QUARTER
    if degrees < 180 - leeway:
        return MoonPhase.WAXING_GIBBOUS
    if degrees <= 180 + leeway:
        return MoonPhase.FULL_MOON
    if degrees < 270 - leeway:
        return MoonPhase.WANING_GIBBOUS
    if degrees <= 270 + leeway:
        return MoonPhase.THIRD_QUARTER
    return MoonPhase.WANING_CRESCENT


def icon_to_byte(icon: WeatherIcon) -> int:
    """WeatherIcon → 线上字节值。"""
    return int(icon)


def icon_from_byte(value: int) -> WeatherIcon:
    """线上字节值 → WeatherIcon（未知值回退为 UNKNOWN）。"""
    try:
        return WeatherIcon(value)
    except ValueError:
        return WeatherIcon.UNKNOWN


def _temp_byte(value: float) -> bytes:
    """摄氏度浮点 → 1 字节补码温度（范围 -128..127，对应 Gadgetbridge 的 (byte)(celsius)）。"""
    number = int(round(value))
    if number < -128 or number > 127:
        number = max(-128, min(127, number))
    return encode_int(number & 0xFF, 1)


def _signed_byte(value: int) -> int:
    """把 1 字节无符号值按补码还原为 -128..127。"""
    return value - 256 if value >= 128 else value


# ---------------------------------------------------------------------------
# 天气数据模型
# ---------------------------------------------------------------------------
@dataclass
class AirQuality:
    """空气质量（可选）。"""

    aqi: int | None = None
    pm25: float | None = None


@dataclass
class HourlyForecast:
    """逐小时预报条目（对应 Gadgetbridge WeatherForecastData.TimeData）。"""

    timestamp: int = 0
    icon: WeatherIcon = WeatherIcon.UNKNOWN
    temperature: float | None = None  # 摄氏度
    precipitation: int | None = None  # 降水概率（%）
    uv_index: float | None = None


@dataclass
class DailyForecast:
    """每日预报条目（对应 Gadgetbridge WeatherForecastData.DayData）。"""

    timestamp: int = 0
    icon: WeatherIcon = WeatherIcon.UNKNOWN
    high_temperature: float | None = None  # 摄氏度
    low_temperature: float | None = None  # 摄氏度
    sunrise: int | None = None  # Unix 时间戳（秒）
    sunset: int | None = None
    moon_rise: int | None = None
    moon_set: int | None = None
    moon_phase: MoonPhase | None = None


@dataclass
class WeatherSpec:
    """天气推送的完整数据模型（参考 Gadgetbridge model/WeatherSpec + Weather.java）。"""

    timestamp: int = 0  # 观测时间（Unix 秒）
    location: str = ""
    current_temperature: float | None = None  # 当前温度（摄氏度）
    feels_like: float | None = None  # 体感温度（摄氏度）
    humidity: int | None = None  # 相对湿度（%）
    current_icon: WeatherIcon = WeatherIcon.UNKNOWN
    today_high: float | None = None  # 今日最高温（摄氏度）
    today_low: float | None = None  # 今日最低温（摄氏度）
    wind_speed: float | None = None  # 风速（km/h）
    wind_direction: int | None = None  # 风向（气象角度 0..360）
    precipitation_probability: int | None = None  # 降水概率（%）
    uv_index: float | None = None
    air_quality: AirQuality | None = None
    source: str | None = None  # 数据来源名称
    observation_time: int | None = None  # 观测时间（Unix 秒，与 timestamp 可不同）
    hourly: list[HourlyForecast] = field(default_factory=list)
    daily: list[DailyForecast] = field(default_factory=list)
    # 今日日出日落/月升月落（Unix 秒）
    sunrise: int | None = None
    sunset: int | None = None
    moon_rise: int | None = None
    moon_set: int | None = None
    moon_phase: MoonPhase | None = None

    # -- 序列化（供数据源转换/持久化/测试使用） --------------------------
    def to_dict(self) -> dict:
        """序列化为普通 dict（嵌套 dataclass 递归展开）。"""
        return {
            "timestamp": self.timestamp,
            "location": self.location,
            "current_temperature": self.current_temperature,
            "feels_like": self.feels_like,
            "humidity": self.humidity,
            "current_icon": int(self.current_icon),
            "today_high": self.today_high,
            "today_low": self.today_low,
            "wind_speed": self.wind_speed,
            "wind_direction": self.wind_direction,
            "precipitation_probability": self.precipitation_probability,
            "uv_index": self.uv_index,
            "air_quality": (
                {"aqi": self.air_quality.aqi, "pm25": self.air_quality.pm25} if self.air_quality else None
            ),
            "source": self.source,
            "observation_time": self.observation_time,
            "hourly": [
                {
                    "timestamp": h.timestamp,
                    "icon": int(h.icon),
                    "temperature": h.temperature,
                    "precipitation": h.precipitation,
                    "uv_index": h.uv_index,
                }
                for h in self.hourly
            ],
            "daily": [
                {
                    "timestamp": d.timestamp,
                    "icon": int(d.icon),
                    "high_temperature": d.high_temperature,
                    "low_temperature": d.low_temperature,
                    "sunrise": d.sunrise,
                    "sunset": d.sunset,
                    "moon_rise": d.moon_rise,
                    "moon_set": d.moon_set,
                    "moon_phase": int(d.moon_phase) if d.moon_phase is not None else None,
                }
                for d in self.daily
            ],
            "sunrise": self.sunrise,
            "sunset": self.sunset,
            "moon_rise": self.moon_rise,
            "moon_set": self.moon_set,
            "moon_phase": int(self.moon_phase) if self.moon_phase is not None else None,
        }

    @classmethod
    def from_dict(cls, data: dict) -> WeatherSpec:
        """从 dict 还原 WeatherSpec（to_dict 的逆操作）。"""
        air_quality = data.get("air_quality")
        return cls(
            timestamp=data.get("timestamp", 0),
            location=data.get("location", ""),
            current_temperature=data.get("current_temperature"),
            feels_like=data.get("feels_like"),
            humidity=data.get("humidity"),
            current_icon=icon_from_byte(data.get("current_icon", int(WeatherIcon.UNKNOWN))),
            today_high=data.get("today_high"),
            today_low=data.get("today_low"),
            wind_speed=data.get("wind_speed"),
            wind_direction=data.get("wind_direction"),
            precipitation_probability=data.get("precipitation_probability"),
            uv_index=data.get("uv_index"),
            air_quality=AirQuality(aqi=air_quality["aqi"], pm25=air_quality["pm25"]) if air_quality else None,
            source=data.get("source"),
            observation_time=data.get("observation_time"),
            hourly=[
                HourlyForecast(
                    timestamp=h.get("timestamp", 0),
                    icon=icon_from_byte(h.get("icon", int(WeatherIcon.UNKNOWN))),
                    temperature=h.get("temperature"),
                    precipitation=h.get("precipitation"),
                    uv_index=h.get("uv_index"),
                )
                for h in data.get("hourly", [])
            ],
            daily=[
                DailyForecast(
                    timestamp=d.get("timestamp", 0),
                    icon=icon_from_byte(d.get("icon", int(WeatherIcon.UNKNOWN))),
                    high_temperature=d.get("high_temperature"),
                    low_temperature=d.get("low_temperature"),
                    sunrise=d.get("sunrise"),
                    sunset=d.get("sunset"),
                    moon_rise=d.get("moon_rise"),
                    moon_set=d.get("moon_set"),
                    moon_phase=MoonPhase(d["moon_phase"]) if d.get("moon_phase") is not None else None,
                )
                for d in data.get("daily", [])
            ],
            sunrise=data.get("sunrise"),
            sunset=data.get("sunset"),
            moon_rise=data.get("moon_rise"),
            moon_set=data.get("moon_set"),
            moon_phase=MoonPhase(data["moon_phase"]) if data.get("moon_phase") is not None else None,
        )


@dataclass
class WeatherSettings:
    """设备能力协商结果（Gadgetbridge Weather.Settings）。"""

    # WeatherSupport 位图
    weather_supported: bool = False
    wind_supported: bool = False
    pm25_supported: bool = False
    temperature_supported: bool = False
    location_name_supported: bool = False
    current_temperature_supported: bool = False
    unit_supported: bool = False
    air_quality_index_supported: bool = False
    # WeatherExtendedSupport 位图
    time_supported: bool = False
    source_supported: bool = False
    weather_icon_supported: bool = False
    # 扩展能力（来自设备状态，Gadgetbridge 由 supportsWeatherExtendedHourForecast 决定）
    extended_hourly_forecast: bool = False
    # WeatherSunMoonSupport 位图
    sun_rise_set_supported: bool = False
    moon_phase_supported: bool = False
    # ExpandCapability（UV 指数支持）
    uv_index_supported: bool = False


# ---------------------------------------------------------------------------
# 15/9 WeatherStart
# ---------------------------------------------------------------------------
class WeatherStartCmd(CommandSpec):
    """15/9 启动天气推送链（Gadgetbridge Weather.WeatherStart）。

    请求：tag1 = 0x03（含义未明，Gadgetbridge TODO）。
    响应：tag 0x7F（结果码位置）= 成功码；Gadgetbridge 认为
    0x000186A0（100000）与 0x000186A3（100003）均表示成功。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x09
    encrypted = True

    class Tags:
        START_VALUE = 1
        SUCCESS_CODE = 0x7F

    @classmethod
    def build_request(cls) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.START_VALUE, b"\x03")]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> int:
        """返回响应中的成功码（无该 tag 时返回 -1）。"""
        tlv = packet.command.find(cls.Tags.SUCCESS_CODE)
        return decode_int(tlv.value) if tlv is not None else -1

    @staticmethod
    def is_success(code: int) -> bool:
        return code in WEATHER_START_SUCCESS_CODES


# ---------------------------------------------------------------------------
# 15/5 WeatherUnit
# ---------------------------------------------------------------------------
class WeatherUnitCmd(CommandSpec):
    """15/5 设置温度单位（Gadgetbridge Weather.WeatherUnitRequest）。

    请求：tag1 = 温度制式（0 = 摄氏，1 = 华氏）。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x05
    encrypted = True

    class Tags:
        TEMPERATURE_FORMAT = 1

    @classmethod
    def build_request(cls, temperature_format: TemperatureFormat) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.TEMPERATURE_FORMAT, encode_int(int(temperature_format), 1))]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> None:
        """该命令无有效响应负载（仅结果码），由 client 层统一校验。"""
        return None


# ---------------------------------------------------------------------------
# 15/2 WeatherSupport
# ---------------------------------------------------------------------------
class WeatherSupportCmd(CommandSpec):
    """15/2 基础能力查询（Gadgetbridge Weather.WeatherSupport）。

    请求：tag1 空值。
    响应：tag1 = 支持位图（1B）：
    bit0 天气 / bit1 风 / bit2 PM2.5 / bit3 温度 / bit4 地点名 /
    bit5 当前温度 / bit6 单位 / bit7 AQI。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x02
    encrypted = True

    class Tags:
        SUPPORT_BITMAP = 1

    @classmethod
    def build_request(cls) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.SUPPORT_BITMAP, b"")]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> WeatherSettings:
        bitmap = decode_int(packet.command.get(cls.Tags.SUPPORT_BITMAP).value)
        return WeatherSettings(
            weather_supported=bool(bitmap & 0x01),
            wind_supported=bool(bitmap & 0x02),
            pm25_supported=bool(bitmap & 0x04),
            temperature_supported=bool(bitmap & 0x08),
            location_name_supported=bool(bitmap & 0x10),
            current_temperature_supported=bool(bitmap & 0x20),
            unit_supported=bool(bitmap & 0x40),
            air_quality_index_supported=bool(bitmap & 0x80),
        )


# ---------------------------------------------------------------------------
# 15/6 WeatherExtendedSupport
# ---------------------------------------------------------------------------
class WeatherExtendedSupportCmd(CommandSpec):
    """15/6 扩展能力查询（Gadgetbridge Weather.WeatherExtendedSupport）。

    请求：tag1 空值。
    响应：tag1 = 位图（2B）：bit0 时间 / bit1 数据源 / bit2 天气图标。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x06
    encrypted = True

    class Tags:
        SUPPORT_BITMAP = 1

    @classmethod
    def build_request(cls) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.SUPPORT_BITMAP, b"")]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> WeatherSettings:
        bitmap = decode_int(packet.command.get(cls.Tags.SUPPORT_BITMAP).value)
        return WeatherSettings(
            time_supported=bool(bitmap & 0x01),
            source_supported=bool(bitmap & 0x02),
            weather_icon_supported=bool(bitmap & 0x04),
        )


# ---------------------------------------------------------------------------
# 15/10 WeatherSunMoonSupport
# ---------------------------------------------------------------------------
class WeatherSunMoonSupportCmd(CommandSpec):
    """15/10 日出日落/月相能力查询（Gadgetbridge Weather.WeatherSunMoonSupport）。

    请求：tag1 空值。
    响应：tag1 = 位图（4B）：bit0 日出日落 / bit1 月相。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x0A
    encrypted = True

    class Tags:
        SUPPORT_BITMAP = 1

    @classmethod
    def build_request(cls) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.SUPPORT_BITMAP, b"")]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> WeatherSettings:
        bitmap = decode_int(packet.command.get(cls.Tags.SUPPORT_BITMAP).value)
        return WeatherSettings(
            sun_rise_set_supported=bool(bitmap & 0x01),
            moon_phase_supported=bool(bitmap & 0x02),
        )


# ---------------------------------------------------------------------------
# 15/4 WeatherDevice
# ---------------------------------------------------------------------------
class WeatherDeviceCmd(CommandSpec):
    """15/4 设备状态确认（Gadgetbridge Weather.WeatherDeviceRequest）。

    请求：tag1 = 状态值（Gadgetbridge 使用 RESULT_SUCCESS_INT = 100000）。
    该命令不加密（isEncrypted = false）。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x04
    encrypted = False

    class Tags:
        STATUS = 1

    @classmethod
    def build_request(cls, status: int = RESULT_SUCCESS_INT) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.STATUS, encode_int(status, 4))]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> int | None:
        tlv = packet.command.find(cls.Tags.STATUS)
        return decode_int(tlv.value) if tlv is not None else None


# ---------------------------------------------------------------------------
# 15/1 CurrentWeather
# ---------------------------------------------------------------------------
class CurrentWeatherCmd(CommandSpec):
    """15/1 当前天气（Gadgetbridge Weather.CurrentWeatherRequest）。

    顶层 tag 结构：
    - 0x81 嵌套：0x02 天气图标 / 0x03 风向+风速（2B：高字节风向编码，低字节蒲福风级）
    - 0x85 嵌套：0x06 今日低温 / 0x07 今日高温（1B 补码温度）
    - 0x04 PM2.5 / 0x08 地点名 / 0x09 当前温度 / 0x0A 温度单位 /
      0x0B AQI / 0x0C 观测时间 / 0x0E 数据源 / 0x0F UV 指数 /
      0x10 湿度 / 0x11 风速值 / 0x12 体感温度

    各字段按对应能力位决定是否发送（未支持则省略）。请求加密。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x01
    encrypted = True

    class Tags:
        NESTED = 0x81
        ICON = 0x02
        WIND = 0x03
        TEMPERATURE_NESTED = 0x85
        TEMPERATURE_LOW = 0x06
        TEMPERATURE_HIGH = 0x07
        PM25 = 0x04
        LOCATION = 0x08
        CURRENT_TEMPERATURE = 0x09
        TEMPERATURE_UNIT = 0x0A
        AIR_QUALITY_INDEX = 0x0B
        OBSERVATION_TIME = 0x0C
        SOURCE = 0x0E
        UV_INDEX = 0x0F
        HUMIDITY = 0x10
        WIND_SPEED = 0x11
        FEELS_LIKE = 0x12

    @classmethod
    def build_request(
        cls,
        spec: WeatherSpec,
        settings: WeatherSettings,
        temperature_format: TemperatureFormat = TemperatureFormat.CELSIUS,
    ) -> Packet:
        tlvs: list[TLV] = []

        # 0x81 嵌套：图标 + 风
        inner = Command()
        if settings.weather_icon_supported and spec.current_icon != WeatherIcon.UNKNOWN:
            inner.append(TLV(cls.Tags.ICON, encode_int(icon_to_byte(spec.current_icon), 1)))
        if settings.wind_supported:
            direction = wind_direction_to_code(spec.wind_direction) if spec.wind_direction is not None else 0
            speed = wind_speed_to_beaufort(spec.wind_speed) if spec.wind_speed is not None else 0
            wind = (direction << 8) | (speed & 0xFF)
            inner.append(TLV(cls.Tags.WIND, encode_int(wind, 2)))
        if len(inner) > 0:
            tlvs.append(TLV(cls.Tags.NESTED, inner.encode()))

        # 0x85 嵌套：今日低温/高温
        if settings.temperature_supported and spec.today_low is not None and spec.today_high is not None:
            temp_inner = Command(
                [
                    TLV(cls.Tags.TEMPERATURE_LOW, _temp_byte(spec.today_low)),
                    TLV(cls.Tags.TEMPERATURE_HIGH, _temp_byte(spec.today_high)),
                ]
            )
            tlvs.append(TLV(cls.Tags.TEMPERATURE_NESTED, temp_inner.encode()))

        if settings.pm25_supported and spec.air_quality is not None and spec.air_quality.pm25 is not None:
            tlvs.append(TLV(cls.Tags.PM25, encode_int(int(round(spec.air_quality.pm25)) & 0xFFFF, 2)))
        if settings.location_name_supported and spec.location:
            tlvs.append(TLV(cls.Tags.LOCATION, spec.location.encode("utf-8")))
        if settings.current_temperature_supported and spec.current_temperature is not None:
            tlvs.append(TLV(cls.Tags.CURRENT_TEMPERATURE, _temp_byte(spec.current_temperature)))
        if settings.unit_supported:
            tlvs.append(TLV(cls.Tags.TEMPERATURE_UNIT, encode_int(int(temperature_format), 1)))
        if (
            settings.air_quality_index_supported
            and spec.air_quality is not None
            and spec.air_quality.aqi is not None
        ):
            tlvs.append(TLV(cls.Tags.AIR_QUALITY_INDEX, encode_int(spec.air_quality.aqi, 2)))
        if settings.time_supported and spec.observation_time is not None:
            tlvs.append(TLV(cls.Tags.OBSERVATION_TIME, encode_int(int(spec.observation_time), 4)))
        if settings.source_supported and spec.source:
            tlvs.append(TLV(cls.Tags.SOURCE, spec.source.encode("utf-8")))
        if settings.uv_index_supported and spec.uv_index is not None:
            tlvs.append(TLV(cls.Tags.UV_INDEX, encode_int(int(round(spec.uv_index)) & 0xFF, 1)))
        if settings.extended_hourly_forecast:
            if spec.humidity is not None:
                tlvs.append(TLV(cls.Tags.HUMIDITY, encode_int(int(spec.humidity) & 0xFF, 1)))
            if spec.wind_speed is not None:
                tlvs.append(TLV(cls.Tags.WIND_SPEED, encode_int(int(round(spec.wind_speed)), 2)))
            if spec.feels_like is not None:
                tlvs.append(TLV(cls.Tags.FEELS_LIKE, _temp_byte(spec.feels_like)))

        return Packet(service_id=cls.service_id, command_id=cls.command_id, command=Command(tlvs))

    @classmethod
    def parse_response(cls, packet: Packet) -> WeatherSpec:
        """把当前天气 TLV 结构解码回 WeatherSpec（往返测试与设备回显解析）。"""
        spec = WeatherSpec()
        nested = packet.command.find(cls.Tags.NESTED)
        if nested is not None:
            for tlv in nested.nested():
                if tlv.tag == cls.Tags.ICON:
                    spec.current_icon = icon_from_byte(tlv.as_int())
                # 0x03 风向(高字节)/蒲福风级(低字节) 为有损编码，不回填 spec.wind_speed；
                # 精确风速（km/h）由顶层 0x11 WIND_SPEED 承载（扩展逐小时预报开启时）。
        temp_nested = packet.command.find(cls.Tags.TEMPERATURE_NESTED)
        if temp_nested is not None:
            for tlv in temp_nested.nested():
                if tlv.tag == cls.Tags.TEMPERATURE_LOW:
                    spec.today_low = float(_signed_byte(tlv.as_int()))
                elif tlv.tag == cls.Tags.TEMPERATURE_HIGH:
                    spec.today_high = float(_signed_byte(tlv.as_int()))
        tlv = packet.command.find(cls.Tags.PM25)
        if tlv is not None:
            spec.air_quality = AirQuality(pm25=float(decode_int(tlv.value)))
        tlv = packet.command.find(cls.Tags.LOCATION)
        if tlv is not None:
            spec.location = tlv.as_str()
        tlv = packet.command.find(cls.Tags.CURRENT_TEMPERATURE)
        if tlv is not None:
            spec.current_temperature = float(_signed_byte(tlv.as_int()))
        tlv = packet.command.find(cls.Tags.AIR_QUALITY_INDEX)
        if tlv is not None:
            spec.air_quality = spec.air_quality or AirQuality()
            spec.air_quality.aqi = decode_int(tlv.value)
        tlv = packet.command.find(cls.Tags.OBSERVATION_TIME)
        if tlv is not None:
            spec.observation_time = decode_int(tlv.value)
        tlv = packet.command.find(cls.Tags.SOURCE)
        if tlv is not None:
            spec.source = tlv.as_str()
        tlv = packet.command.find(cls.Tags.UV_INDEX)
        if tlv is not None:
            spec.uv_index = float(tlv.as_int())
        tlv = packet.command.find(cls.Tags.HUMIDITY)
        if tlv is not None:
            spec.humidity = tlv.as_int()
        tlv = packet.command.find(cls.Tags.WIND_SPEED)
        if tlv is not None:
            spec.wind_speed = float(decode_int(tlv.value))
        tlv = packet.command.find(cls.Tags.FEELS_LIKE)
        if tlv is not None:
            spec.feels_like = float(_signed_byte(tlv.as_int()))
        return spec


# ---------------------------------------------------------------------------
# 15/8 WeatherForecastData
# ---------------------------------------------------------------------------
class WeatherForecastCmd(CommandSpec):
    """15/8 逐小时 + 每日预报（Gadgetbridge Weather.WeatherForecastData.Request）。

    顶层结构：
    - tag 0x81 嵌套（逐小时）：内部为多个 tag 0x82 条目，每个条目含
      0x03 时间戳(4B) / 0x04 图标 / 0x05 温度(1B) / 0x06 降水概率 / 0x07 UV
    - tag 0x90 嵌套（每日）：内部为多个 tag 0x91 条目，每个条目含
      0x12 时间戳(4B) / 0x13 图标 / 0x14 最高温 / 0x15 最低温 /
      0x16 日出 / 0x17 日落 / 0x1A 月升 / 0x1B 月落 / 0x1E 月相

    各字段按能力位决定是否发送。请求加密；报文较大时由 client 自动分片。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x08
    encrypted = True

    class Tags:
        HOURLY_NESTED = 0x81
        HOURLY_ENTRY = 0x82
        DAILY_NESTED = 0x90
        DAILY_ENTRY = 0x91
        # 逐小时条目字段
        H_TIMESTAMP = 0x03
        H_ICON = 0x04
        H_TEMPERATURE = 0x05
        H_PRECIPITATION = 0x06
        H_UV_INDEX = 0x07
        # 每日条目字段
        D_TIMESTAMP = 0x12
        D_ICON = 0x13
        D_HIGH = 0x14
        D_LOW = 0x15
        D_SUNRISE = 0x16
        D_SUNSET = 0x17
        D_MOONRISE = 0x1A
        D_MOONSET = 0x1B
        D_MOON_PHASE = 0x1E

    @classmethod
    def build_request(
        cls,
        hourly: list[HourlyForecast],
        daily: list[DailyForecast],
        settings: WeatherSettings,
    ) -> Packet:
        tlvs: list[TLV] = []

        if hourly:
            container = Command()
            for item in hourly:
                entry = Command([TLV(cls.Tags.H_TIMESTAMP, encode_int(int(item.timestamp), 4))])
                if settings.weather_icon_supported and item.icon != WeatherIcon.UNKNOWN:
                    entry.append(TLV(cls.Tags.H_ICON, encode_int(icon_to_byte(item.icon), 1)))
                if item.temperature is not None and (
                    settings.temperature_supported or settings.current_temperature_supported
                ):
                    entry.append(TLV(cls.Tags.H_TEMPERATURE, _temp_byte(item.temperature)))
                if settings.extended_hourly_forecast and item.precipitation is not None:
                    entry.append(TLV(cls.Tags.H_PRECIPITATION, encode_int(int(item.precipitation) & 0xFF, 1)))
                if settings.extended_hourly_forecast and item.uv_index is not None:
                    entry.append(TLV(cls.Tags.H_UV_INDEX, encode_int(int(round(item.uv_index)) & 0xFF, 1)))
                container.append(TLV(cls.Tags.HOURLY_ENTRY, entry.encode()))
            tlvs.append(TLV(cls.Tags.HOURLY_NESTED, container.encode()))

        if daily:
            container = Command()
            for item in daily:
                entry = Command([TLV(cls.Tags.D_TIMESTAMP, encode_int(int(item.timestamp), 4))])
                if settings.weather_icon_supported and item.icon != WeatherIcon.UNKNOWN:
                    entry.append(TLV(cls.Tags.D_ICON, encode_int(icon_to_byte(item.icon), 1)))
                if settings.temperature_supported:
                    if item.high_temperature is not None:
                        entry.append(TLV(cls.Tags.D_HIGH, _temp_byte(item.high_temperature)))
                    if item.low_temperature is not None:
                        entry.append(TLV(cls.Tags.D_LOW, _temp_byte(item.low_temperature)))
                if settings.sun_rise_set_supported:
                    if item.sunrise:
                        entry.append(TLV(cls.Tags.D_SUNRISE, encode_int(int(item.sunrise), 4)))
                    if item.sunset:
                        entry.append(TLV(cls.Tags.D_SUNSET, encode_int(int(item.sunset), 4)))
                    if item.moon_rise:
                        entry.append(TLV(cls.Tags.D_MOONRISE, encode_int(int(item.moon_rise), 4)))
                    if item.moon_set:
                        entry.append(TLV(cls.Tags.D_MOONSET, encode_int(int(item.moon_set), 4)))
                if settings.moon_phase_supported and item.moon_phase is not None:
                    entry.append(TLV(cls.Tags.D_MOON_PHASE, encode_int(int(item.moon_phase), 1)))
                container.append(TLV(cls.Tags.DAILY_ENTRY, entry.encode()))
            tlvs.append(TLV(cls.Tags.DAILY_NESTED, container.encode()))

        return Packet(service_id=cls.service_id, command_id=cls.command_id, command=Command(tlvs))

    @classmethod
    def parse_response(cls, packet: Packet) -> tuple[list[HourlyForecast], list[DailyForecast]]:
        """把预报 TLV 结构解码回 (逐小时列表, 每日列表)（往返测试与设备回显解析）。"""
        hourly: list[HourlyForecast] = []
        daily: list[DailyForecast] = []

        nested = packet.command.find(cls.Tags.HOURLY_NESTED)
        if nested is not None:
            for entry in nested.nested():
                if entry.tag != cls.Tags.HOURLY_ENTRY:
                    continue
                item = HourlyForecast()
                for tlv in entry.nested():
                    if tlv.tag == cls.Tags.H_TIMESTAMP:
                        item.timestamp = decode_int(tlv.value)
                    elif tlv.tag == cls.Tags.H_ICON:
                        item.icon = icon_from_byte(tlv.as_int())
                    elif tlv.tag == cls.Tags.H_TEMPERATURE:
                        item.temperature = float(_signed_byte(tlv.as_int()))
                    elif tlv.tag == cls.Tags.H_PRECIPITATION:
                        item.precipitation = tlv.as_int()
                    elif tlv.tag == cls.Tags.H_UV_INDEX:
                        item.uv_index = float(tlv.as_int())
                hourly.append(item)

        nested = packet.command.find(cls.Tags.DAILY_NESTED)
        if nested is not None:
            for entry in nested.nested():
                if entry.tag != cls.Tags.DAILY_ENTRY:
                    continue
                item = DailyForecast()
                for tlv in entry.nested():
                    if tlv.tag == cls.Tags.D_TIMESTAMP:
                        item.timestamp = decode_int(tlv.value)
                    elif tlv.tag == cls.Tags.D_ICON:
                        item.icon = icon_from_byte(tlv.as_int())
                    elif tlv.tag == cls.Tags.D_HIGH:
                        item.high_temperature = float(_signed_byte(tlv.as_int()))
                    elif tlv.tag == cls.Tags.D_LOW:
                        item.low_temperature = float(_signed_byte(tlv.as_int()))
                    elif tlv.tag == cls.Tags.D_SUNRISE:
                        item.sunrise = decode_int(tlv.value)
                    elif tlv.tag == cls.Tags.D_SUNSET:
                        item.sunset = decode_int(tlv.value)
                    elif tlv.tag == cls.Tags.D_MOONRISE:
                        item.moon_rise = decode_int(tlv.value)
                    elif tlv.tag == cls.Tags.D_MOONSET:
                        item.moon_set = decode_int(tlv.value)
                    elif tlv.tag == cls.Tags.D_MOON_PHASE:
                        item.moon_phase = MoonPhase(tlv.as_int())
                daily.append(item)

        return hourly, daily


# ---------------------------------------------------------------------------
# 15/7 WeatherErrorSimple / 15/12 WeatherErrorExtended
# ---------------------------------------------------------------------------
class WeatherErrorSimpleCmd(CommandSpec):
    """15/7 简单错误上报（Gadgetbridge Weather.WeatherErrorSimple）。

    请求：tag1 = 错误码（WeatherErrorCode）。请求加密。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x07
    encrypted = True

    class Tags:
        ERROR_CODE = 1

    @classmethod
    def build_request(cls, error_code: WeatherErrorCode) -> Packet:
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.ERROR_CODE, encode_int(int(error_code), 1))]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> None:
        return None


class WeatherErrorExtendedCmd(CommandSpec):
    """15/12 扩展错误上报（Gadgetbridge Weather.WeatherErrorExtended）。

    请求：tag 0x81 嵌套，内部 0x02 = 错误码，可选 0x03 = 1（仅网络错误且为服务端错误）。
    请求加密。
    """

    service_id = WEATHER_SERVICE_ID
    command_id = 0x0C
    encrypted = True

    class Tags:
        NESTED = 0x81
        ERROR_CODE = 0x02
        SERVER_ERROR = 0x03

    @classmethod
    def build_request(cls, error_code: WeatherErrorCode, server_error: bool = False) -> Packet:
        inner = Command([TLV(cls.Tags.ERROR_CODE, encode_int(int(error_code), 1))])
        if error_code == WeatherErrorCode.NETWORK_ERROR and server_error:
            inner.append(TLV(cls.Tags.SERVER_ERROR, b"\x01"))
        return Packet(
            service_id=cls.service_id,
            command_id=cls.command_id,
            command=Command([TLV(cls.Tags.NESTED, inner.encode())]),
        )

    @classmethod
    def parse_response(cls, packet: Packet) -> None:
        return None


__all__ = [
    "RESULT_SUCCESS_INT",
    "WEATHER_SERVICE_ID",
    "WEATHER_START_SUCCESS_CODES",
    "AirQuality",
    "CurrentWeatherCmd",
    "DailyForecast",
    "HourlyForecast",
    "MoonPhase",
    "TemperatureFormat",
    "WeatherDeviceCmd",
    "WeatherErrorCode",
    "WeatherErrorExtendedCmd",
    "WeatherErrorSimpleCmd",
    "WeatherExtendedSupportCmd",
    "WeatherForecastCmd",
    "WeatherIcon",
    "WeatherSettings",
    "WeatherSpec",
    "WeatherStartCmd",
    "WeatherSunMoonSupportCmd",
    "WeatherUnitCmd",
    "WeatherSupportCmd",
    "degrees_to_moon_phase",
    "icon_from_byte",
    "icon_to_byte",
    "wind_direction_to_code",
    "wind_speed_to_beaufort",
]
