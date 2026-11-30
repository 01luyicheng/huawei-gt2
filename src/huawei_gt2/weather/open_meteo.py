"""Open-Meteo 天气数据源（免费、无需 API Key）。

API 文档：https://open-meteo.com/en/docs
请求示例：
    https://api.open-meteo.com/v1/forecast?latitude=39.9&longitude=116.4
        &current=temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,wind_speed_10m,wind_direction_10m
        &hourly=temperature_2m,weather_code,precipitation_probability,uv_index
        &daily=weather_code,temperature_2m_max,temperature_2m_min,sunrise,sunset,uv_index_max
        &timezone=auto&timeformat=unixtime&forecast_days=7

使用 timeformat=unixtime，返回的时间字段直接是 Unix 秒，免去时区换算。
天气现象用 WMO 天气代码（weather_code），本模块映射为手表 WeatherIcon。
"""

from __future__ import annotations

from urllib.parse import urlencode

from ..services.weather import (
    DailyForecast,
    HourlyForecast,
    WeatherIcon,
    WeatherSpec,
)
from ._http import fetch_json
from .base import ProviderError, WeatherProvider, validate_coordinates

OPEN_METEO_URL = "https://api.open-meteo.com/v1/forecast"

# WMO 天气代码 -> 手表图标（https://open-meteo.com/en/docs 的 Weather variable documentation）
_WMO_ICON: dict[int, WeatherIcon] = {
    0: WeatherIcon.SUNNY,
    1: WeatherIcon.SUNNY,
    2: WeatherIcon.CLOUDY,
    3: WeatherIcon.OVERCAST,
    45: WeatherIcon.FOG,
    48: WeatherIcon.FOG,
    51: WeatherIcon.LIGHT_RAIN,
    53: WeatherIcon.LIGHT_RAIN,
    55: WeatherIcon.RAIN,
    56: WeatherIcon.FREEZING_RAIN,
    57: WeatherIcon.FREEZING_RAIN,
    61: WeatherIcon.LIGHT_RAIN,
    63: WeatherIcon.RAIN,
    65: WeatherIcon.HEAVY_RAIN,
    66: WeatherIcon.FREEZING_RAIN,
    67: WeatherIcon.FREEZING_RAIN,
    71: WeatherIcon.LIGHT_SNOW,
    73: WeatherIcon.SNOW,
    75: WeatherIcon.HEAVY_SNOW,
    77: WeatherIcon.SNOW_FLURRIES,
    80: WeatherIcon.SHOWERS,
    81: WeatherIcon.RAIN,
    82: WeatherIcon.HEAVY_RAIN,
    85: WeatherIcon.SNOW_FLURRIES,
    86: WeatherIcon.HEAVY_SNOW,
    95: WeatherIcon.THUNDERSTORMS,
    96: WeatherIcon.THUNDER_AND_HAIL,
    99: WeatherIcon.THUNDER_AND_HAIL,
}


def wmo_code_to_icon(code: int | None) -> WeatherIcon:
    """WMO 天气代码 → 手表 WeatherIcon（未知回退 UNKNOWN）。"""
    if code is None:
        return WeatherIcon.UNKNOWN
    return _WMO_ICON.get(int(code), WeatherIcon.UNKNOWN)


def _number(value: object) -> float | None:
    """把 JSON 数值安全转换为 float（None/空串/非法返回 None）。"""
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _int(value: object) -> int | None:
    number = _number(value)
    return int(round(number)) if number is not None else None


def _list(data: dict, key: str) -> list:
    value = data.get(key)
    return value if isinstance(value, list) else []


class OpenMeteoProvider(WeatherProvider):
    """Open-Meteo 数据源。"""

    name = "open-meteo"

    def __init__(self, timeout: float = 10.0, base_url: str = OPEN_METEO_URL) -> None:
        self.timeout = timeout
        self.base_url = base_url

    def get_weather(self, lat: float, lon: float) -> WeatherSpec:
        validate_coordinates(lat, lon)
        url = self.build_url(lat, lon)
        data = fetch_json(url, timeout=self.timeout)
        return self.parse(data)

    def build_url(self, lat: float, lon: float) -> str:
        params = {
            "latitude": f"{lat}",
            "longitude": f"{lon}",
            "current": (
                "temperature_2m,relative_humidity_2m,apparent_temperature,weather_code,"
                "wind_speed_10m,wind_direction_10m"
            ),
            "hourly": "temperature_2m,weather_code,precipitation_probability,uv_index",
            "daily": "weather_code,temperature_2m_max,temperature_2m_min,sunrise,sunset,uv_index_max",
            "timezone": "auto",
            "timeformat": "unixtime",
            "forecast_days": "7",
        }
        return self.base_url + "?" + urlencode(params)

    def parse(self, data: dict) -> WeatherSpec:
        """把 Open-Meteo JSON 解析为 WeatherSpec（测试可直接调用）。"""
        current = data.get("current")
        if not isinstance(current, dict):
            raise ProviderError("Open-Meteo 响应缺少 current 字段")
        hourly = data.get("hourly") if isinstance(data.get("hourly"), dict) else {}
        daily = data.get("daily") if isinstance(data.get("daily"), dict) else {}

        hourly_list = self._parse_hourly(hourly)
        daily_list = self._parse_daily(daily)

        timestamp = _int(current.get("time")) or 0
        today_high = daily_list[0].high_temperature if daily_list else None
        today_low = daily_list[0].low_temperature if daily_list else None
        sunrise = daily_list[0].sunrise if daily_list else None
        sunset = daily_list[0].sunset if daily_list else None

        return WeatherSpec(
            timestamp=timestamp,
            location=data.get("timezone", "") or "",
            current_temperature=_number(current.get("temperature_2m")),
            feels_like=_number(current.get("apparent_temperature")),
            humidity=_int(current.get("relative_humidity_2m")),
            current_icon=wmo_code_to_icon(current.get("weather_code")),
            today_high=today_high,
            today_low=today_low,
            wind_speed=_number(current.get("wind_speed_10m")),
            wind_direction=_int(current.get("wind_direction_10m")),
            precipitation_probability=hourly_list[0].precipitation if hourly_list else None,
            uv_index=hourly_list[0].uv_index if hourly_list else None,
            air_quality=None,  # Open-Meteo 基础接口不含空气质量
            source="open-meteo",
            observation_time=timestamp,
            hourly=hourly_list,
            daily=daily_list,
            sunrise=sunrise,
            sunset=sunset,
        )

    def _parse_hourly(self, hourly: dict, limit: int = 24) -> list[HourlyForecast]:
        times = _list(hourly, "time")
        temps = _list(hourly, "temperature_2m")
        codes = _list(hourly, "weather_code")
        precip = _list(hourly, "precipitation_probability")
        uv = _list(hourly, "uv_index")
        result: list[HourlyForecast] = []
        for index in range(min(limit, len(times))):
            result.append(
                HourlyForecast(
                    timestamp=_int(times[index]) or 0,
                    icon=wmo_code_to_icon(codes[index] if index < len(codes) else None),
                    temperature=_number(temps[index]) if index < len(temps) else None,
                    precipitation=_int(precip[index]) if index < len(precip) else None,
                    uv_index=_number(uv[index]) if index < len(uv) else None,
                )
            )
        return result

    def _parse_daily(self, daily: dict, limit: int = 7) -> list[DailyForecast]:
        times = _list(daily, "time")
        codes = _list(daily, "weather_code")
        highs = _list(daily, "temperature_2m_max")
        lows = _list(daily, "temperature_2m_min")
        sunrise = _list(daily, "sunrise")
        sunset = _list(daily, "sunset")
        result: list[DailyForecast] = []
        for index in range(min(limit, len(times))):
            result.append(
                DailyForecast(
                    timestamp=_int(times[index]) or 0,
                    icon=wmo_code_to_icon(codes[index] if index < len(codes) else None),
                    high_temperature=_number(highs[index]) if index < len(highs) else None,
                    low_temperature=_number(lows[index]) if index < len(lows) else None,
                    sunrise=_int(sunrise[index]) if index < len(sunrise) else None,
                    sunset=_int(sunset[index]) if index < len(sunset) else None,
                )
            )
        return result


__all__ = ["OPEN_METEO_URL", "OpenMeteoProvider", "wmo_code_to_icon"]
