"""services/weather.py、weather/ 数据源抽象 与 client.push_weather 流程的单元测试。

全部离线，不触碰真实蓝牙。HTTP 通过 monkeypatch 模拟；push_weather 在
MockTransport 配对的 MockWatch 上跑全流程。
"""

import asyncio

import pytest

from huawei_gt2.client import ClientConfig, Gt2Client
from huawei_gt2.frames import Packet
from huawei_gt2.mock_device import MockWatch
from huawei_gt2.services import weather as w
from huawei_gt2.services.weather import (
    AirQuality,
    CurrentWeatherCmd,
    DailyForecast,
    HourlyForecast,
    MoonPhase,
    WeatherExtendedSupportCmd,
    WeatherForecastCmd,
    WeatherIcon,
    WeatherSettings,
    WeatherSpec,
    WeatherStartCmd,
    WeatherSunMoonSupportCmd,
    WeatherSupportCmd,
    wind_direction_to_code,
    wind_speed_to_beaufort,
)
from huawei_gt2.tlv import TLV, Command, encode_int
from huawei_gt2.transport import MockTransport
from huawei_gt2.weather import get_provider
from huawei_gt2.weather.base import ProviderError
from huawei_gt2.weather.open_meteo import OpenMeteoProvider, wmo_code_to_icon
from huawei_gt2.weather.push import push_weather
from huawei_gt2.weather.qweather import QWeatherProvider

SHARED_KEY = bytes.fromhex("00112233445566778899aabbccddeeff")


def _make_watch(**kwargs) -> MockWatch:
    return MockWatch(key=SHARED_KEY, **kwargs)


def _client(watch: MockWatch, **config_kwargs) -> Gt2Client:
    config = ClientConfig(
        key=SHARED_KEY,
        client_mac="AA:BB:CC:DD:EE:FF",
        device_mac=watch.device_mac,
        **config_kwargs,
    )
    transport_kwargs = config_kwargs.pop("transport_kwargs", {})
    transport = MockTransport("client", **transport_kwargs)
    transport.pair(watch.transport)
    return Gt2Client(transport, config)


def _packet(sid: int, cid: int, *tlvs: TLV) -> Packet:
    return Packet(service_id=sid, command_id=cid, command=Command(list(tlvs)))


# ---------------------------------------------------------------------------
# 枚举与转换
# ---------------------------------------------------------------------------
class TestWeatherIcon:
    def test_values(self):
        assert int(WeatherIcon.SUNNY) == 0x00
        assert int(WeatherIcon.CLOUDY) == 0x01
        assert int(WeatherIcon.OVERCAST) == 0x02
        assert int(WeatherIcon.THUNDERSTORMS) == 0x04
        assert int(WeatherIcon.RAIN) == 0x08
        assert int(WeatherIcon.SNOW) == 0x0F
        assert int(WeatherIcon.FOG) == 0x12
        assert int(WeatherIcon.HAZY) == 0x35
        assert int(WeatherIcon.UNKNOWN) == 0x63

    def test_icon_to_from_byte(self):
        assert w.icon_to_byte(WeatherIcon.RAIN) == 0x08
        assert w.icon_from_byte(0x08) == WeatherIcon.RAIN
        assert w.icon_from_byte(0xFF) == WeatherIcon.UNKNOWN


class TestMoonPhase:
    def test_conversion(self):
        assert w.degrees_to_moon_phase(0) == MoonPhase.NEW_MOON
        assert w.degrees_to_moon_phase(90) == MoonPhase.FIRST_QUARTER
        assert w.degrees_to_moon_phase(180) == MoonPhase.FULL_MOON
        assert w.degrees_to_moon_phase(270) == MoonPhase.THIRD_QUARTER
        assert w.degrees_to_moon_phase(-1) is None
        assert w.degrees_to_moon_phase(361) is None


class TestWindConversion:
    def test_direction_code(self):
        assert wind_direction_to_code(0) == 8
        assert wind_direction_to_code(45) == 1  # NE
        assert wind_direction_to_code(90) == 2  # E
        assert wind_direction_to_code(180) == 4  # S
        assert wind_direction_to_code(270) == 6  # W
        assert wind_direction_to_code(-1) == 0
        assert wind_direction_to_code(361) == 0

    def test_beaufort(self):
        assert wind_speed_to_beaufort(0) == 0
        assert wind_speed_to_beaufort(1) == 1
        assert wind_speed_to_beaufort(5) == 2
        assert wind_speed_to_beaufort(118) == 12


class TestTempEncoding:
    def test_temp_byte_roundtrip(self):
        assert w._temp_byte(18.5) == b"\x12"
        assert w._temp_byte(-5) == b"\xfb"
        assert w._signed_byte(0xFB) == -5
        assert w._signed_byte(0x12) == 18


# ---------------------------------------------------------------------------
# WeatherSpec 序列化
# ---------------------------------------------------------------------------
class TestWeatherSpecSerialization:
    def test_to_dict_from_dict_roundtrip(self):
        spec = WeatherSpec(
            timestamp=1700000000,
            location="北京",
            current_temperature=18.5,
            feels_like=17.0,
            humidity=60,
            current_icon=WeatherIcon.SUNNY,
            today_high=25.0,
            today_low=10.0,
            wind_speed=12.0,
            wind_direction=180,
            precipitation_probability=30,
            uv_index=5.5,
            source="open-meteo",
            observation_time=1700000000,
        )
        spec.air_quality = AirQuality(aqi=42, pm25=12.5)
        spec.hourly = [
            HourlyForecast(timestamp=1700000000 + 3600, icon=WeatherIcon.CLOUDY, temperature=20.0)
        ]
        spec.daily = [
            DailyForecast(
                timestamp=1700000000,
                icon=WeatherIcon.RAIN,
                high_temperature=28.0,
                low_temperature=16.0,
                sunrise=1700000000,
                sunset=1700086400,
                moon_phase=MoonPhase.FULL_MOON,
            )
        ]

        data = spec.to_dict()
        assert data["location"] == "北京"
        assert data["current_temperature"] == 18.5
        assert data["current_icon"] == int(WeatherIcon.SUNNY)
        assert data["air_quality"]["aqi"] == 42
        assert data["hourly"][0]["icon"] == int(WeatherIcon.CLOUDY)
        assert data["daily"][0]["moon_phase"] == int(MoonPhase.FULL_MOON)
        assert data["daily"][0]["moon_phase"] == int(MoonPhase.FULL_MOON)

        restored = WeatherSpec.from_dict(data)
        assert restored.current_temperature == 18.5
        assert restored.location == "北京"
        assert restored.current_icon == WeatherIcon.SUNNY
        assert restored.air_quality.aqi == 42
        assert restored.air_quality.pm25 == 12.5
        assert len(restored.hourly) == 1
        assert restored.hourly[0].temperature == 20.0
        assert len(restored.daily) == 1
        assert restored.daily[0].moon_phase == MoonPhase.FULL_MOON
        assert restored.daily[0].moon_phase == MoonPhase.FULL_MOON


# ---------------------------------------------------------------------------
# 命令构造与解析
# ---------------------------------------------------------------------------
class TestCurrentWeatherCmd:
    def test_request_gates_on_settings(self):
        spec = WeatherSpec(
            location="Beijing", current_temperature=18.5, current_icon=WeatherIcon.SUNNY,
        )
        settings = WeatherSettings()  # 全不支持
        packet = CurrentWeatherCmd.build_request(spec, settings)
        assert packet.encode_payload() == bytes([15, 1])  # 仅 SS CC，无 TLV

        settings.unit_supported = True
        packet = CurrentWeatherCmd.build_request(spec, settings)
        tlvs = list(packet.command)
        tags = [t.tag for t in tlvs]
        assert 0x0A in tags  # 温度单位

    def test_request_full(self):
        settings = WeatherSettings(
            weather_supported=True, wind_supported=True, pm25_supported=True,
            temperature_supported=True, location_name_supported=True,
            current_temperature_supported=True, unit_supported=True,
            air_quality_index_supported=True, time_supported=True,
            source_supported=True, uv_index_supported=True,
            weather_icon_supported=True, extended_hourly_forecast=True,
        )
        spec = WeatherSpec(
            timestamp=1700000000, location="Beijing", current_temperature=18.5,
            feels_like=17.0, humidity=60, current_icon=WeatherIcon.SUNNY,
            today_high=25.0, today_low=10.0, wind_speed=12.0, wind_direction=180,
            precipitation_probability=30, uv_index=5.5, source="test",
            observation_time=1700000000,
        )
        spec.air_quality = AirQuality(aqi=42, pm25=12.5)
        packet = CurrentWeatherCmd.build_request(spec, settings)
        payload = packet.encode_payload()
        assert payload[:2] == bytes([15, 1])
        parsed = CurrentWeatherCmd.parse_response(packet)
        assert parsed.current_icon == WeatherIcon.SUNNY
        assert parsed.current_temperature == 18.0
        assert parsed.today_high == 25.0
        assert parsed.today_low == 10.0
        assert parsed.humidity == 60
        # 精确风速（km/h）由顶层 0x11 WIND_SPEED 承载
        assert parsed.wind_speed == 12.0
        assert parsed.uv_index == 6.0  # 5.5 取整到 6
        assert parsed.source == "test"
        assert parsed.location == "Beijing"

    def test_parse_unsupported_fields_absent(self):
        packet = _packet(15, 1, TLV(0x81, Command([TLV(0x02, b"\x00")]).encode()))
        parsed = CurrentWeatherCmd.parse_response(packet)
        assert parsed.current_icon == WeatherIcon.SUNNY


class TestWeatherSupportCmd:
    def test_request(self):
        packet = WeatherSupportCmd.build_request()
        assert (packet.service_id, packet.command_id) == (15, 2)
        assert list(packet.command)[0].tag == 1

    def test_parse_response(self):
        packet = _packet(15, 2, TLV(1, bytes([0xFF])))
        settings = WeatherSupportCmd.parse_response(packet)
        assert settings.weather_supported
        assert settings.wind_supported
        assert settings.pm25_supported
        assert settings.temperature_supported
        assert settings.location_name_supported
        assert settings.current_temperature_supported
        assert settings.unit_supported
        assert settings.air_quality_index_supported

        packet = _packet(15, 2, TLV(1, bytes([0x00])))
        settings = WeatherSupportCmd.parse_response(packet)
        assert not settings.weather_supported


class TestWeatherExtendedSupportCmd:
    def test_parse_response(self):
        packet = _packet(15, 6, TLV(1, encode_int(0x05, 2)))  # bit0 + bit2
        settings = WeatherExtendedSupportCmd.parse_response(packet)
        assert settings.time_supported
        assert not settings.source_supported
        assert settings.weather_icon_supported


class TestWeatherSunMoonSupportCmd:
    def test_parse_response(self):
        packet = _packet(15, 10, TLV(1, encode_int(0x03, 4)))
        settings = WeatherSunMoonSupportCmd.parse_response(packet)
        assert settings.sun_rise_set_supported
        assert settings.moon_phase_supported


class TestWeatherStartCmd:
    def test_request(self):
        packet = WeatherStartCmd.build_request()
        assert (packet.service_id, packet.command_id) == (15, 9)
        assert list(packet.command)[0].tag == 1
        assert list(packet.command)[0].value == b"\x03"

    def test_parse_and_success(self):
        assert WeatherStartCmd.is_success(0x000186A0)
        assert WeatherStartCmd.is_success(0x000186A3)
        assert not WeatherStartCmd.is_success(100001)
        packet = _packet(15, 9, TLV(0x7F, encode_int(0x000186A0, 4)))
        assert WeatherStartCmd.parse_response(packet) == 0x000186A0


class TestWeatherForecastCmd:
    def test_build_parse_roundtrip(self):
        settings = WeatherSettings(
            weather_icon_supported=True, temperature_supported=True,
            extended_hourly_forecast=True, sun_rise_set_supported=True,
            moon_phase_supported=True,
        )
        hourly = [
            HourlyForecast(timestamp=1700000000 + 3600 * i, icon=WeatherIcon.SUNNY, temperature=20.0 + i)
            for i in range(3)
        ]
        daily = [
            DailyForecast(
                timestamp=1700000000 + 86400 * i, icon=WeatherIcon.RAIN,
                high_temperature=28.0, low_temperature=16.0,
                sunrise=1700000000, sunset=1700086400,
                moon_rise=1700010000, moon_set=1700080000, moon_phase=MoonPhase.FULL_MOON,
            )
            for i in range(2)
        ]
        packet = WeatherForecastCmd.build_request(hourly, daily, settings)
        parsed_hourly, parsed_daily = WeatherForecastCmd.parse_response(packet)
        assert len(parsed_hourly) == 3
        assert len(parsed_daily) == 2
        assert parsed_hourly[0].temperature == 20.0
        assert parsed_hourly[1].temperature == 21.0
        assert parsed_daily[0].high_temperature == 28.0
        assert parsed_daily[0].moon_phase == MoonPhase.FULL_MOON
        assert parsed_daily[0].sunrise == 1700000000


# ---------------------------------------------------------------------------
# 数据源抽象（mock HTTP）
# ---------------------------------------------------------------------------
class TestOpenMeteoProvider:
    CURRENT_JSON = {
        "latitude": 39.9, "longitude": 116.4, "timezone": "Asia/Shanghai",
        "current": {
            "time": 1700000000, "temperature_2m": 18.5, "relative_humidity_2m": 60,
            "apparent_temperature": 17.0, "weather_code": 0,
            "wind_speed_10m": 12.0, "wind_direction_10m": 180,
        },
        "hourly": {
            "time": [1700000000 + 3600 * i for i in range(24)],
            "temperature_2m": [20.0] * 24,
            "weather_code": [1] * 24,
            "precipitation_probability": [10] * 24,
            "uv_index": [1.0] * 24,
        },
        "daily": {
            "time": [1700000000 + 86400 * i for i in range(7)],
            "weather_code": [0] * 7,
            "temperature_2m_max": [25.0] * 7,
            "temperature_2m_min": [10.0] * 7,
            "sunrise": [1700000000] * 7,
            "sunset": [1700086400] * 7,
            "uv_index_max": [6.0] * 7,
        },
    }

    def test_get_weather(self, monkeypatch):
        def fake(url, **kwargs):
            assert "api.open-meteo.com" in url
            assert "latitude=39.9" in url
            return dict(self.CURRENT_JSON)

        monkeypatch.setattr("huawei_gt2.weather.open_meteo.fetch_json", fake)
        provider = OpenMeteoProvider()
        spec = provider.get_weather(lat=39.9, lon=116.4)
        assert abs(spec.current_temperature - 18.5) < 1e-9
        assert spec.humidity == 60
        assert spec.current_icon == WeatherIcon.SUNNY
        assert spec.wind_speed == 12.0
        assert spec.wind_direction == 180
        assert len(spec.hourly) == 24
        assert len(spec.daily) == 7
        assert spec.source == "open-meteo"
        assert spec.air_quality is None

    def test_wmo_mapping(self):
        assert wmo_code_to_icon(0) == WeatherIcon.SUNNY
        assert wmo_code_to_icon(2) == WeatherIcon.CLOUDY
        assert wmo_code_to_icon(3) == WeatherIcon.OVERCAST
        assert wmo_code_to_icon(95) == WeatherIcon.THUNDERSTORMS
        assert wmo_code_to_icon(9999) == WeatherIcon.UNKNOWN

    def test_invalid_coordinates(self):
        provider = OpenMeteoProvider()
        with pytest.raises(ProviderError):
            provider.get_weather(lat=200, lon=0)


class TestQWeatherProvider:
    NOW_JSON = {"code": "200", "now": {"obsTime": "2023-11-15T12:00:00+08:00", "temp": "18.5",
        "feelsLike": "17.0", "icon": "100", "text": "晴", "wind360": "180", "windDir": "南风",
        "windScale": "2", "windSpeed": "12", "humidity": "60", "precip": "0"}}
    H24_JSON = {"code": "200", "hourly": [
        {"fxTime": "2023-11-15T13:00:00+08:00", "temp": "19.0", "icon": "101", "pop": "20"}
    ]}
    D7_JSON = {"code": "200", "daily": [
        {"fxDate": "2023-11-15", "sunrise": "2023-11-15T06:30:00+08:00",
         "sunset": "2023-11-15T17:45:00+08:00", "moonrise": "2023-11-15T18:00:00+08:00",
         "moonset": "2023-11-15T06:15:00+08:00", "moonPhase": "满月", "iconDay": "100",
         "tempMax": "28.0", "tempMin": "16.0", "uvIndex": "6"}
    ]}
    AIR_JSON = {"code": "200", "now": {"aqi": "42", "pm2p5": "12"}}

    def _install(self, monkeypatch):
        def fake(url, **kwargs):
            if "/v7/weather/now" in url:
                return self.NOW_JSON
            if "/v7/weather/24h" in url:
                return self.H24_JSON
            if "/v7/weather/7d" in url:
                return self.D7_JSON
            if "/v7/air/now" in url:
                return self.AIR_JSON
            raise AssertionError(f"未知 URL: {url}")

        monkeypatch.setattr("huawei_gt2.weather.qweather.fetch_json", fake)

    def test_get_weather(self, monkeypatch):
        self._install(monkeypatch)
        provider = QWeatherProvider(key="fake-key")
        spec = provider.get_weather(lat=39.9, lon=116.4)
        assert abs(spec.current_temperature - 18.5) < 1e-9
        assert spec.humidity == 60
        assert spec.current_icon == WeatherIcon.SUNNY
        assert spec.wind_direction == 180
        assert spec.wind_speed == 12.0
        assert spec.precipitation_probability == 20
        assert spec.today_high == 28.0
        assert spec.today_low == 16.0
        assert spec.moon_phase == MoonPhase.FULL_MOON
        assert spec.uv_index == 6.0
        assert spec.source == "qweather"
        assert spec.air_quality is not None
        assert spec.air_quality.aqi == 42
        assert abs(spec.air_quality.pm25 - 12.0) < 1e-9

    def test_no_key_raises(self, monkeypatch):
        monkeypatch.delenv("QWEATHER_KEY", raising=False)
        with pytest.raises(ProviderError):
            QWeatherProvider()

    def test_invalid_coordinates(self):
        provider = QWeatherProvider(key="k")
        with pytest.raises(ProviderError):
            provider.get_weather(lat=0, lon=200)

    def test_parse_method(self):
        provider = QWeatherProvider(key="k")
        spec = provider.parse(self.NOW_JSON, self.H24_JSON, self.D7_JSON, self.AIR_JSON)
        assert spec.current_temperature == 18.5


class TestGetProvider:
    def test_open_meteo(self):
        provider = get_provider("open-meteo")
        assert isinstance(provider, OpenMeteoProvider)
        provider = get_provider("open_meteo")
        assert isinstance(provider, OpenMeteoProvider)

    def test_qweather(self, monkeypatch):
        monkeypatch.setenv("QWEATHER_KEY", "fake-key")
        provider = get_provider("qweather")
        assert isinstance(provider, QWeatherProvider)

    def test_unknown(self):
        with pytest.raises(ProviderError):
            get_provider("nonexistent")


# ---------------------------------------------------------------------------
# client.push_weather 端到端流程（MockTransport）
# ---------------------------------------------------------------------------
class TestPushWeatherFlow:
    def test_push_weather_full_flow(self):
        async def scenario():
            watch = _make_watch()
            client = _client(watch)
            await client.connect()
            await client.handshake()
            assert client.state.name == "READY"

            spec = WeatherSpec(
                timestamp=1700000000, location="Beijing", current_temperature=18.5,
                current_icon=WeatherIcon.SUNNY, today_high=25.0, today_low=10.0,
                wind_speed=12.0, wind_direction=180,
            )
            negotiated = await push_weather(client, spec)
            assert negotiated.weather_supported
            assert negotiated.unit_supported
            assert negotiated.weather_icon_supported

            cmds = [(p.service_id, p.command_id) for p in watch.requests if p.service_id == 15]
            assert (15, 9) in cmds   # WeatherStart
            assert (15, 5) in cmds   # WeatherUnit
            assert (15, 2) in cmds   # WeatherSupport
            assert (15, 6) in cmds   # WeatherExtendedSupport
            assert (15, 10) in cmds  # WeatherSunMoonSupport
            assert (15, 1) in cmds   # CurrentWeather
            assert (15, 8) in cmds   # WeatherForecast
            assert (15, 4) in cmds   # WeatherDevice

            await client.disconnect()

        asyncio.run(scenario())

    def test_push_weather_forecast_only_settings(self):
        """只协商支持图标/温度，其余字段被省略，依然能推送。"""
        async def scenario():
            watch = _make_watch()
            client = _client(watch)
            await client.connect()
            await client.handshake()
            settings = WeatherSettings(
                temperature_supported=True, weather_icon_supported=True,
            )
            spec = WeatherSpec(current_temperature=18.5, current_icon=WeatherIcon.RAIN)
            negotiated = await push_weather(client, spec, settings=settings)
            assert negotiated.temperature_supported
            await client.disconnect()

        asyncio.run(scenario())

    def test_push_weather_skip_bond(self):
        async def scenario():
            watch = _make_watch()
            client = _client(watch)
            client.config.skip_bond = True
            client.config.skip_encryption = True
            await client.connect()
            await client.handshake()
            spec = WeatherSpec(current_temperature=18.5)
            await push_weather(client, spec)
            await client.disconnect()

        asyncio.run(scenario())
