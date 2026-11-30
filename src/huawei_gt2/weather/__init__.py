"""天气数据源工厂：根据名称选择 WeatherProvider。

支持：
- "open-meteo"（默认免费，无需 API Key）；
- "qweather"（和风天气，需 API Key：参数 key 或环境变量 QWEATHER_KEY）。

用法：
    from huawei_gt2.weather import get_provider

    provider = get_provider("open-meteo", lat=..., lon=...)
    spec = provider.get_weather(lat=..., lon=...)
"""

from __future__ import annotations

from .base import ProviderError, WeatherProvider
from .open_meteo import OpenMeteoProvider
from .qweather import QWeatherProvider

SUPPORTED_PROVIDERS = ("open-meteo", "open_meteo", "openmeteo", "qweather", "hefeng")


def get_provider(name: str, **cfg) -> WeatherProvider:
    """工厂：按数据源名称构造 WeatherProvider。

    Args:
        name: 数据源名称，支持 "open-meteo" / "qweather"；
        **cfg: OpenMeteoProvider / QWeatherProvider 的构造参数
            （open-meteo：timeout, base_url；qweather：key, host, timeout, with_air_quality）。

    Returns:
        WeatherProvider 实例。

    Raises:
        ProviderError: 未知数据源名称；或 qweather 未配置 API Key。
    """
    normalized = str(name).strip().lower().replace("-", "").replace("_", "")
    if normalized in ("openmeteo", "openmeteoapi"):
        return OpenMeteoProvider(**cfg)
    if normalized in ("qweather", "hefengweather", "hefeng"):
        return QWeatherProvider(**cfg)
    raise ProviderError(f"不支持的天气数据源: {name!r}（支持: {', '.join(SUPPORTED_PROVIDERS)}）")


__all__ = ["SUPPORTED_PROVIDERS", "get_provider"]
