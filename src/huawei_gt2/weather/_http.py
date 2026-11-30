"""HTTP 请求辅助（标准库 urllib，避免额外依赖）。

所有函数都是同步的；调用方（CLI）可在事件循环外使用，或放入线程池。
测试通过 monkeypatch 本模块的 fetch_json 实现离线 mock。
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request

from .base import ProviderError

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 10.0
DEFAULT_HEADERS = {"User-Agent": "huawei-gt2/0.1 (+https://example.invalid)"}


def fetch_json(url: str, timeout: float = DEFAULT_TIMEOUT, headers: dict[str, str] | None = None) -> dict:
    """GET 一个 URL 并解析 JSON 响应（dict）。

    网络错误、HTTP 错误、JSON 解析失败统一转换为 ProviderError。
    """
    request_headers = dict(DEFAULT_HEADERS)
    if headers:
        request_headers.update(headers)
    request = urllib.request.Request(url, headers=request_headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 — 仅 https 公网 API
            raw = response.read()
    except urllib.error.HTTPError as exc:
        raise ProviderError(f"HTTP {exc.code}: {url}") from exc
    except urllib.error.URLError as exc:
        raise ProviderError(f"网络请求失败: {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise ProviderError(f"请求超时: {url}") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProviderError(f"响应不是合法 JSON: {url}") from exc
    if not isinstance(data, dict):
        raise ProviderError(f"响应 JSON 顶层不是对象: {url}")
    return data


__all__ = ["DEFAULT_TIMEOUT", "fetch_json"]
