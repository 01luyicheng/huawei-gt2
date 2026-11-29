"""LPv2 服务层：通用常量与各服务（DeviceConfig 等）的命令定义。"""

from __future__ import annotations

from enum import IntEnum

# 通用 TLV tag（出处：huawei-lpv2 wiki/Communication-Protocol + huawei/services/__init__.py）
TAG_ENCRYPTION = 124  # 加密标志，已知值 0x01
TAG_INIT_VECTOR = 125  # AES IV
TAG_CIPHER_TEXT = 126  # 密文
TAG_RESULT = 127  # 结果码（4 字节大端）


class ResultCode(IntEnum):
    """通用结果码（出处：huawei-lpv2 wiki/Communication-Protocol）。"""

    OK = 100000
    FAILURE = 100001
    NOT_SUPPORTED = 100002
    PERMISSION_DENIED = 100003
    SYSTEM_BUSY = 100004
    FORMAT_ERROR = 100005
    PARAMETER_ERROR = 100006
    OUT_OF_MEMORY = 100007
    RESPONSE_TIMEOUT = 100008
    ERROR = 100009


class CommandError(Exception):
    """设备返回非 OK 结果码时抛出。"""

    def __init__(self, result: int, service_id: int, command_id: int) -> None:
        self.result = result
        self.service_id = service_id
        self.command_id = command_id
        name = ResultCode(result).name if result in ResultCode.__members__.values() else "UNKNOWN"
        super().__init__(f"命令 1/{command_id} 失败: {result} ({name})")
