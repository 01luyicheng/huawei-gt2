"""和风天气（QWeather）天气数据源（免费开发者 Key 需申请）。

API 文档：https://dev.qweather.com
环境变量：QWEATHER_KEY（未提供时可显式传入 key 参数）。

请求示例（v7）：
    https://api.qweather.com/v7/weather/now?location=116.40,39.90&key=...
    https://api.qweather.com/v7/weather/24h?location=...
    https://api.qweather.com/v7/weather/7d?location=...
    https://api.qweather.com/v7/air/now?location=...

位置格式为“经度,纬度”。返回时间为带偏移的 ISO 8601 字符串，需换算为 Unix 秒。
"""

from __future__ import annotations

from datetime import datetime, timezone

from ..services.weather import (
    AirQuality,
    DailyForecast,
    HourlyForecast,
    MoonPhase,
    WeatherIcon,
    WeatherSpec,
)
from ._http import fetch_json
from .base import ProviderError, WeatherProvider, validate_coordinates

# 和风天气天气图标代码 -> 手表 WeatherIcon（https://dev.qweather.com/zh/docs/icon）
_QWEATHER_ICON: dict[str, WeatherIcon] = {
    # 晴
    "100": WeatherIcon.SUNNY,
    "101": WeatherIcon.SUNNY,
    "102": WeatherIcon.CLOUDY,
    "103": WeatherIcon.CLOUDY,
    # 多云/阴
    "104": WeatherIcon.OVERCAST,
    # 夜间晴/云
    "150": WeatherIcon.SUNNY,
    "151": WeatherIcon.CLOUDY,
    "152": WeatherIcon.CLOUDY,
    "153": WeatherIcon.CLOUDY,
    # 雨
    "300": WeatherIcon.SHOWERS,
    "301": WeatherIcon.HEAVY_RAIN,
    "302": WeatherIcon.THUNDERSTORMS,
    "303": WeatherIcon.THUNDERSTORMS,
    "304": WeatherIcon.THUNDER_AND_HAIL,
    "305": WeatherIcon.LIGHT_RAIN,
    "306": WeatherIcon.RAIN,
    "307": WeatherIcon.HEAVY_RAIN,
    "308": WeatherIcon.SEVERE_RAIN_STORMS,
    "309": WeatherIcon.LIGHT_RAIN,
    "310": WeatherIcon.RAIN_STORM,
    "311": WeatherIcon.HEAVY_RAIN_STORMS,
    "312": WeatherIcon.SEVERE_RAIN_STORMS,
    "313": WeatherIcon.FREEZING_RAIN,
    "314": WeatherIcon.LIGHT_TO_MODERATE_RAIN,
    "315": WeatherIcon.MODERATE_TO_HEAVY_RAIN,
    "316": WeatherIcon.HEAVY_TO_SEVERE_RAIN,
    "317": WeatherIcon.SEVERE_TO_TORRENTIAL_RAIN,
    "318": WeatherIcon.HEAVY_TO_TORRENTIAL_RAIN,
    "399": WeatherIcon.RAIN,
    # 雨雪
    "319": WeatherIcon.SLEET,
    "320": WeatherIcon.SLEET,
    "321": WeatherIcon.SLEET,
    "322": WeatherIcon.SLEET,
    # 雪
    "400": WeatherIcon.LIGHT_SNOW,
    "401": WeatherIcon.SNOW,
    "402": WeatherIcon.HEAVY_SNOW,
    "403": WeatherIcon.SNOWSTORMS,
    "404": WeatherIcon.SLEET,
    "405": WeatherIcon.SLEET,
    "406": WeatherIcon.SLEET,
    "407": WeatherIcon.SNOW_FLURRIES,
    "408": WeatherIcon.LIGHT_TO_MODERATE_SNOW,
    "409": WeatherIcon.MODERATE_TO_HEAVY_SNOW,
    "410": WeatherIcon.HEAVY_SNOW_TO_BLIZZARD,
    "499": WeatherIcon.SNOW,
    # 大气/扬沙
    "500": WeatherIcon.FOG,
    "501": WeatherIcon.FOG,
    "502": WeatherIcon.HAZY,
    "503": WeatherIcon.SAND,
    "504": WeatherIcon.DUST,
    "507": WeatherIcon.DUST_STORM,
    "508": WeatherIcon.SANDSTORMS,
    "509": WeatherIcon.FOG,
    "510": WeatherIcon.FOG,
    "511": WeatherIcon.HAZY,
    "512": WeatherIcon.HAZY,
    "513": WeatherIcon.HAZY,
    "514": WeatherIcon.SANDSTORMS,
    "515": WeatherIcon.SANDSTORMS,
    # 极端/其它
    "900": WeatherIcon.HOT,
    "901": WeatherIcon.COLD,
    "999": WeatherIcon.UNKNOWN,
}

# 和风天气月相中文名 -> MoonPhase
_MOON_PHASE_TEXT: dict[str, MoonPhase] = {
    "新月": MoonPhase.NEW_MOON,
    "蛾眉月": MoonPhase.WAXING_CRESCENT,
    "上弦月": MoonPhase.FIRST_QUARTER,
    "盈凸月": MoonPhase.WAXING_GIBBOUS,
    "满月": MoonPhase.FULL_MOON,
    "亏凸月": MoonPhase.WANING_GIBBOUS,
    "下弦月": MoonPhase.THIRD_QUARTER,
    "残月": MoonPhase.WANING_CRESCENT,
}


def icon_to_weather_icon(code: str | None) -> WeatherIcon:
    """和风天气图标代码 -> 手表 WeatherIcon（未知回退 UNKNOWN）。"""
    if code is None:
        return WeatherIcon.UNKNOWN
    return _QWEATHER_ICON.get(code, WeatherIcon.UNKNOWN)


def iso_to_timestamp(value: str | None) -> int | None:
    """ISO 8601 带时区字符串 -> Unix 秒。"""
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp())


def _number(value: object) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _int(value: object) -> int | None:
    number = _number(value)
    return int(round(number)) if number is not None else None


def _as_list(value: object) -> list:
    return value if isinstance(value, list) else []


class QWeatherProvider(WeatherProvider):
    """和风天气数据源（需 API Key）。"""

    name = "qweather"

    def __init__(
        self,
        key: str | None = None,
        host: str = "devapi.qweather.com",
        timeout: float = 10.0,
        with_air_quality: bool = True,
        scheme: str = "https",
    ) -> None:
        if not key:
            import os

            key = os.environ.get("QWEATHER_KEY", "")
        if not key:
            raise ProviderError("和风天气需要 API Key（传入 key 参数或设置 QWEATHER_KEY 环境变量）")
        self.key = key
        self.host = host
        self.timeout = timeout
        self.with_air_quality = with_air_quality
        self.scheme = scheme

    def _url(self, path: str, extra: str = "") -> str:
        separator = "&" if extra else ""
        return f"{self.scheme}://{self.host}{path}?key={self.key}{separator}{extra}"

    def get_weather(self, lat: float, lon: float) -> WeatherSpec:
        validate_coordinates(lat, lon)
        location = f"{lon},{lat}"
        now = fetch_json(self._url(f"/v7/weather/now?location={location}"), timeout=self.timeout)
        h24 = fetch_json(self._url(f"/v7/weather/24h?location={location}"), timeout=self.timeout)
        d7 = fetch_json(self._url(f"/v7/weather/7d?location={location}"), timeout=self.timeout)
        air = None
        if self.with_air_quality:
            try:
                air = fetch_json(self._url(f"/v7/air/now?location={location}"), timeout=self.timeout)
            except ProviderError:
                air = None
        return self.parse(now, h24, d7, air)

    def parse(self, now: dict, h24: dict, d7: dict, air: dict | None) -> WeatherSpec:
        """把和风天气 JSON 解析为 WeatherSpec（测试可直接调用）。"""

        def ok(payload: dict) -> dict:
            code = payload.get("code")
            if code != "200":
                raise ProviderError(f"和风天气 API 返回 code={code}")
            return payload

        now = ok(now)
        h24 = ok(h24)
        d7 = ok(d7)

        current = now.get("now", {})
        timestamp = iso_to_timestamp(current.get("obsTime")) or 0

        hourly = self._parse_hourly(h24.get("hourly"))
        daily = self._parse_daily(d7.get("daily"))

        today_high = daily[0].high_temperature if daily else None
        today_low = daily[0].low_temperature if daily else None
        sunrise = daily[0].sunrise if daily else None
        sunset = daily[0].sunset if daily else None
        moon_rise = daily[0].moon_rise if daily else None
        moon_set = daily[0].moon_set if daily else None
        moon_phase = daily[0].moon_phase if daily else None

        air_quality = None
        if air:
            air_now = air.get("now", {})
            air_quality = AirQuality(
                aqi=_int(air_now.get("aqi")),
                pm25=_number(air_now.get("pm2p5")),
            )

        return WeatherSpec(
            timestamp=timestamp,
            location=now.get("fxLink", "") or "",
            current_temperature=_number(current.get("temp")),
            feels_like=_number(current.get("feelsLike")),
            humidity=_int(current.get("humidity")),
            current_icon=icon_to_weather_icon(current.get("icon")),
            today_high=today_high,
            today_low=today_low,
            wind_speed=_number(current.get("windSpeed")),
            wind_direction=_int(current.get("wind360")),
            precipitation_probability=hourly[0].precipitation if hourly else None,
            uv_index=_number(d7.get("daily", [{}])[0].get("uvIndex")) if d7.get("daily") else None,
            air_quality=air_quality,
            source="qweather",
            observation_time=timestamp,
            hourly=hourly,
            daily=daily,
            sunrise=sunrise,
            sunset=sunset,
            moon_rise=moon_rise,
            moon_set=moon_set,
            moon_phase=moon_phase,
        )

    def _parse_hourly(self, hourly_list: list, limit: int = 24) -> list[HourlyForecast]:
        result: list[HourlyForecast] = []
        for item in _as_list(hourly_list)[:limit]:
            result.append(
                HourlyForecast(
                    timestamp=iso_to_timestamp(item.get("fxTime")) or 0,
                    icon=icon_to_weather_icon(item.get("icon")),
                    temperature=_number(item.get("temp")),
                    precipitation=_int(item.get("pop")),
                )
            )
        return result

    def _parse_daily(self, daily_list: list, limit: int = 7) -> list[DailyForecast]:
        result: list[DailyForecast] = []
        for item in _as_list(daily_list)[:limit]:
            result.append(
                DailyForecast(
                    timestamp=iso_to_timestamp(item.get("fxDate")) or 0,
                    icon=icon_to_weather_icon(item.get("iconDay")),
                    high_temperature=_number(item.get("tempMax")),
                    low_temperature=_number(item.get("tempMin")),
                    sunrise=iso_to_timestamp(item.get("sunrise")),
                    sunset=iso_to_timestamp(item.get("sunset")),
                    moon_rise=iso_to_timestamp(item.get("moonrise")),
                    moon_set=iso_to_timestamp(item.get("moonset")),
                    moon_phase=_MOON_PHASE_TEXT.get(item.get("moonPhase", "")) if item.get("moonPhase") else None,
                )
            )
        return result


__all__ = ["QWeatherProvider", "icon_to_weather_icon", "iso_to_timestamp"]
