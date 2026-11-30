"""天气数据源抽象。

任何数据源都实现 WeatherProvider 接口，把经纬度转换为统一的 WeatherSpec。
"""

from __future__ import annotations

from abc import ABC, abstractmethod

from ..services.weather import WeatherSpec


class ProviderError(Exception):
    """天气数据源错误基类（网络失败、配置缺失、数据格式异常等）。"""


class WeatherProvider(ABC):
    """天气数据源抽象。"""

    #: 数据源名称（用于工厂与日志）
    name: str = "base"

    @abstractmethod
    def get_weather(self, lat: float, lon: float) -> WeatherSpec:
        """获取指定经纬度的天气数据。

        Args:
            lat: 纬度（-90..90）
            lon: 经度（-180..180）

        Returns:
            统一的 WeatherSpec（温度单位摄氏度，风速单位 km/h，时间为 Unix 秒）。
        """
        raise NotImplementedError


__all__ = ["ProviderError", "WeatherProvider"]


def validate_coordinates(lat: float, lon: float) -> None:
    """校验经纬度范围，非法时抛 ProviderError。"""
    if not -90.0 <= lat <= 90.0:
        raise ProviderError(f"纬度超出范围: {lat}")
    if not -180.0 <= lon <= 180.0:
        raise ProviderError(f"经度超出范围: {lon}")
