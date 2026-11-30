"""天气推送高层编排：能力协商 -> 当前天气 -> 预报 -> 设备状态确认。

client 只暴露低层 request()（Packet -> Packet），本模块负责把
WeatherSpec 翻译成「能力协商 + 数据推送」的执行顺序，供后续接入
client.push_weather。

编排顺序（对齐 Gadgetbridge HuaweiWeatherManager.sendWeather）：

1. 15/9 WeatherStart              启动天气推送链
2. 15/5 WeatherUnit                温度单位（设备支持单位时）
3. 15/2 WeatherSupport             基础能力位
4. 15/6 WeatherExtendedSupport     扩展能力位（时间/数据源/天气图标/逐小时预报）
5. 15/10 WeatherSunMoonSupport     日出/月相能力位
6. 15/1 CurrentWeather             当前天气
7. 15/8 WeatherForecast            逐小时 + 每日预报
8. 15/4 WeatherDevice              设备状态确认（成功）

BR/EDR（skip_encryption）模式下 client.request 会自行忽略加密标志。
"""

from __future__ import annotations

import logging

from ..services import CommandError
from ..services import weather as weather_svc
from ..services.weather import (
    CurrentWeatherCmd,
    TemperatureFormat,
    WeatherDeviceCmd,
    WeatherExtendedSupportCmd,
    WeatherForecastCmd,
    WeatherSettings,
    WeatherSpec,
    WeatherStartCmd,
    WeatherSunMoonSupportCmd,
    WeatherSupportCmd,
    WeatherUnitCmd,
)

logger = logging.getLogger(__name__)


async def push_weather(
    client,  # noqa: ANN001 — 仅依赖异步 request()，避免与 client 循环导入
    weather_spec: WeatherSpec,
    temperature_format: TemperatureFormat = TemperatureFormat.CELSIUS,
    settings: WeatherSettings | None = None,
) -> WeatherSettings:
    """对已握手就绪的 client 推送一份天气数据。

    Args:
        client: 已处在 READY 状态的 Gt2Client（或任何具备 async request() 的桩）。
        weather_spec: 天气数据（由天气数据源产生）。
        temperature_format: 目标温度制式（默认摄氏）。
        settings: 若已有能力信息可传入，避免重复协商；缺省时全程协商。

    Returns:
        协商得到的 WeatherSettings。
    """
    negotiated = settings if settings is not None else await negotiate(client)

    # 1. 15/9 WeatherStart：响应结果码由 client.request 校验（Gadgetbridge 把
    #    100000/100003 视为成功；client 仅把 100000 当 OK，失败时按需收敛）。
    try:
        resp = await client.request(WeatherStartCmd.build_request(), encrypted=WeatherStartCmd.encrypted)
    except CommandError as exc:
        if exc.result not in weather_svc.WEATHER_START_SUCCESS_CODES:
            raise
        logger.info("15/9 WeatherStart 宽松收敛：设备结果码 %d（仍视为成功）", exc.result)
    else:
        code = WeatherStartCmd.parse_response(resp)
        logger.info("15/9 WeatherStart 成功码: %d", code)

    # 2. 15/5 WeatherUnit：若设备不支持单位则缺省摄氏度
    temperature_format = temperature_format if negotiated.unit_supported else TemperatureFormat.CELSIUS
    await client.request(WeatherUnitCmd.build_request(temperature_format), encrypted=WeatherUnitCmd.encrypted)

    # 6. 15/1 CurrentWeather
    await client.request(
        CurrentWeatherCmd.build_request(weather_spec, negotiated, temperature_format),
        encrypted=CurrentWeatherCmd.encrypted,
    )

    # 7. 15/8 WeatherForecast（逐小时最多 24 条，每日最多 8 条，报文较大会自动分片）
    await client.request(
        WeatherForecastCmd.build_request(
            hourly=weather_spec.hourly[:24],
            daily=weather_spec.daily[:8],
            settings=negotiated,
        ),
        encrypted=WeatherForecastCmd.encrypted,
    )

    # 8. 15/4 WeatherDevice：设备状态确认
    await client.request(WeatherDeviceCmd.build_request(), encrypted=WeatherDeviceCmd.encrypted)

    return negotiated


async def negotiate(client) -> WeatherSettings:
    """依次完成 15/2 -> 15/6 -> 15/10 能力协商，合并为单一 WeatherSettings。"""
    base = WeatherSupportCmd.parse_response(await client.request(WeatherSupportCmd.build_request(), encrypted=True))
    extended = WeatherExtendedSupportCmd.parse_response(
        await client.request(WeatherExtendedSupportCmd.build_request(), encrypted=True)
    )
    sunmoon = WeatherSunMoonSupportCmd.parse_response(
        await client.request(WeatherSunMoonSupportCmd.build_request(), encrypted=True)
    )
    return WeatherSettings(
        weather_supported=base.weather_supported,
        wind_supported=base.wind_supported,
        pm25_supported=base.pm25_supported,
        temperature_supported=base.temperature_supported,
        location_name_supported=base.location_name_supported,
        current_temperature_supported=base.current_temperature_supported,
        unit_supported=base.unit_supported,
        air_quality_index_supported=base.air_quality_index_supported,
        time_supported=extended.time_supported,
        source_supported=extended.source_supported,
        weather_icon_supported=extended.weather_icon_supported,
        extended_hourly_forecast=(
            extended.time_supported or extended.source_supported or extended.weather_icon_supported
        ),
        sun_rise_set_supported=sunmoon.sun_rise_set_supported,
        moon_phase_supported=sunmoon.moon_phase_supported,
        uv_index_supported=base.air_quality_index_supported,
    )


__all__ = ["negotiate", "push_weather"]
