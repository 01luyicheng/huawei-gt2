"""LPv2 协议加密与认证辅助。

- 认证（1/19）为挑战-响应式 HMAC-SHA256 双重摘要；
- 命令加密使用 AES-128-CBC（PKCS7）或 AES-128-GCM（无填充），依设备而定；
- 绑定密钥用设备 MAC 地址派生的密钥做 AES 加密后随 1/14 发送。

协议出处：
- https://github.com/zyv/huawei-lpv2/wiki/Communication-Protocol
- https://github.com/zyv/huawei-lpv2/blob/master/huawei/protocol.py（MIT）
- Gadgetbridge HuaweiCrypto.java（AGPL-3.0，仅作协议事实参考）：
  https://codeberg.org/Freeyourgadget/Gadgetbridge/src/branch/master/app/src/main/java/nodomain/freeyourgadget/gadgetbridge/devices/huawei/HuaweiCrypto.java
- Gadgetbridge GetAuthRequest.java（challenge/response 取 64B 摘要前 32B，
  nonce 拼接顺序为 server_nonce || client_nonce）。

注意：以上握手/认证参数尚未在真机上验证（见 README 状态矩阵）。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from enum import IntEnum

from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_LENGTH = 16
AES_KEY_SIZE = 16
IV_LENGTH = 16

ENCRYPTION_COUNTER_MAX = 0xFFFFFFFF


class AuthVersion(IntEnum):
    """认证算法版本（来自链路参数响应 tag5 的前 2 字节）。"""

    V1 = 1
    V2 = 2
    V3 = 3
    # V4 用于 Honor 健康类设备（Gadgetbridge：V4 摘要复用 V1 的密钥材料）
    V4 = 4


# 每个认证版本固定的摘要密钥材料（协议常量，出处见模块 docstring）
DIGEST_SECRETS: dict[AuthVersion, bytes] = {
    AuthVersion.V1: bytes.fromhex("70FB6C24035FDB552F38898AEEDE3F69"),
    AuthVersion.V2: bytes.fromhex("93ACDEF76ACB09857DBFE5261AABCD78"),
    AuthVersion.V3: bytes.fromhex("9C2763A9CCE134766DE3FF6118200553"),
    # V4 沿用 V1 密钥材料（Gadgetbridge HuaweiCrypto.getDigestSecret）
    AuthVersion.V4: bytes.fromhex("70FB6C24035FDB552F38898AEEDE3F69"),
}

# 认证消息前缀：challenge 用 0x0100，response 用 0x0110（Gadgetbridge 约定）。
# 注：huawei-lpv2 的实现两处均使用 0x0110，两者尚未经真机比对验证。
MESSAGE_CHALLENGE = b"\x01\x00"
MESSAGE_RESPONSE = b"\x01\x10"


def generate_nonce() -> bytes:
    """生成 16 字节随机 nonce。"""
    return secrets.token_bytes(NONCE_LENGTH)


def compute_digest(secret: bytes, message: bytes, nonce: bytes) -> bytes:
    """双重 HMAC-SHA256 摘要（32 字节）。

    step1 = HMAC-SHA256(key=secret || message, msg=nonce)
    digest = HMAC-SHA256(key=step1, msg=nonce)

    黄金向量（huawei-lpv2 test_protocol.py，MIT）：
        compute_digest(V1 密钥材料, b"", b"")
        = BD376640CD6273FBAEA3251BF34F513DE3B5F34A95DC9B6FDDB93AD596703B0
    """
    key = secret + message
    step1 = hmac.new(key, nonce, hashlib.sha256).digest()
    return hmac.new(step1, nonce, hashlib.sha256).digest()


def digest_challenge(auth_version: AuthVersion, client_nonce: bytes, server_nonce: bytes) -> bytes:
    """客户端发给设备的挑战值（1/19 请求 tag1）。"""
    return compute_digest(DIGEST_SECRETS[AuthVersion(auth_version)], MESSAGE_CHALLENGE, server_nonce + client_nonce)


def digest_response(auth_version: AuthVersion, client_nonce: bytes, server_nonce: bytes) -> bytes:
    """期望设备返回的应答值（校验 1/19 响应 tag1）。"""
    return compute_digest(DIGEST_SECRETS[AuthVersion(auth_version)], MESSAGE_RESPONSE, server_nonce + client_nonce)


def next_iv(counter: int) -> tuple[int, bytes]:
    """生成下一个加密 IV：12 字节随机 + 4 字节大端计数器。

    计数器回绕：到 0xFFFFFFFF 后回到 1（出处：huawei-lpv2 initialization_vector）。
    """
    if counter == ENCRYPTION_COUNTER_MAX:
        counter = 1
    else:
        counter += 1
    return counter, generate_nonce()[:-4] + counter.to_bytes(4, "big")


def create_secret_key(auth_version: AuthVersion, mac_address: str) -> bytes:
    """由设备 MAC 地址派生 16 字节密钥（用于加密绑定密钥）。

    算法（huawei-lpv2 create_secret_key / Gadgetbridge HuaweiCrypto.createSecretKey）：
      mixed[i] = ((k1[i] << 4) ^ k2[i]) & 0xFF
      h = SHA256(mixed)
      final[i] = ((h[i] >> 6) ^ mac_key[i]) & 0xFF，mac_key = (MAC 去冒号 + "0000") 的 ASCII
      key = SHA256(final)[:16]

    黄金向量（huawei-lpv2 test_protocol.py）：V1 + FF:FF:FF:FF:FF:CC
      -> EEFF25872ABB191A15378524AFC089E6
    """
    version = AuthVersion(auth_version)
    if version == AuthVersion.V1:
        key1 = bytes.fromhex("6F756A796D777134636C763933373879")
        key2 = bytes.fromhex("6231306A676664397937767375646139")
    else:  # V2/V3/V4 均使用同一组（Gadgetbridge SECRET_KEY_1_v23）
        key1 = bytes.fromhex("5553 86FC 6320 07AA 8649 3522 B86A E25C".replace(" ", ""))
        key2 = bytes.fromhex("3307 9BC5 7A88 6D3C F561 3709 6F22 8000".replace(" ", ""))

    mac_key = (mac_address.replace(":", "") + "0000").encode("ascii")

    mixed = bytes(((a << 4) ^ b) & 0xFF for a, b in zip(key1, key2, strict=True))
    mixed_hash = hashlib.sha256(mixed).digest()
    # SHA256 为 32 字节，与 16 字节 mac_key 截断配对（与参考实现一致）
    final = bytes(((h >> 6) ^ m) & 0xFF for h, m in zip(mixed_hash, mac_key, strict=False))
    return hashlib.sha256(final).digest()[:AES_KEY_SIZE]


def encrypt_cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-128-CBC + PKCS7 填充。"""
    padder = padding.PKCS7(8 * AES_KEY_SIZE).padder()
    padded = padder.update(data) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return enc.update(padded) + enc.finalize()


def decrypt_cbc(data: bytes, key: bytes, iv: bytes) -> bytes:
    """AES-128-CBC 解密 + 去 PKCS7 填充。"""
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = dec.update(data) + dec.finalize()
    unpadder = padding.PKCS7(8 * AES_KEY_SIZE).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def encrypt_gcm(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """AES-128-GCM（无填充，128 位认证标签附在密文尾部）。"""
    return AESGCM(key).encrypt(nonce, data, None)


def decrypt_gcm(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """AES-128-GCM 解密（无填充）。"""
    return AESGCM(key).decrypt(nonce, data, None)


class CryptoError(ValueError):
    """加解密失败。"""


def decrypt_payload(ciphertext: bytes, key: bytes, iv: bytes, use_gcm: bool) -> bytes:
    """按设备协商的算法解密（GCM 或 CBC）。"""
    try:
        return decrypt_gcm(ciphertext, key, iv) if use_gcm else decrypt_cbc(ciphertext, key, iv)
    except Exception as exc:  # noqa: BLE001 — 统一转成协议层错误
        raise CryptoError(f"解密失败（use_gcm={use_gcm}）: {exc}") from exc


def encrypt_payload(plaintext: bytes, key: bytes, iv: bytes, use_gcm: bool) -> bytes:
    """按设备协商的算法加密（GCM 或 CBC）。"""
    try:
        return encrypt_gcm(plaintext, key, iv) if use_gcm else encrypt_cbc(plaintext, key, iv)
    except Exception as exc:  # noqa: BLE001 — 统一转成协议层错误
        raise CryptoError(f"加密失败（use_gcm={use_gcm}）: {exc}") from exc
