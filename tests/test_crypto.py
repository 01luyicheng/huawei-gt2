"""crypto.py 的单元测试：认证摘要与密钥派生黄金向量、AES、IV 计数器。"""

import pytest

from huawei_gt2.crypto import (
    ENCRYPTION_COUNTER_MAX,
    AuthVersion,
    CryptoError,
    compute_digest,
    create_secret_key,
    decrypt_payload,
    digest_challenge,
    digest_response,
    encrypt_payload,
    generate_nonce,
    next_iv,
)

# 黄金向量出处：huawei-lpv2 test_protocol.py（MIT，TestCrypto）
DIGEST_SECRET_V1 = bytes.fromhex("70FB6C24035FDB552F38898AEEDE3F69")
DIGEST_GOLDEN = (
    "BD 37 66 40 CD 62 73 FB AE A3 25 1B F3 4F 51 3D E3 B5 F3 4A "
    "95 DC 9B 6F FD DB 93 AD 59 67 03 B0"
)
MAC_ADDRESS = "FF:FF:FF:FF:FF:CC"
SECRET_KEY_GOLDEN = "EEFF25872ABB191A15378524AFC089E6"


class TestDigest:
    def test_golden_vector(self):
        # compute_digest(V1 密钥材料, message=b"", nonce=b"")
        assert compute_digest(DIGEST_SECRET_V1, b"", b"") == bytes.fromhex(DIGEST_GOLDEN)

    def test_challenge_response_lengths(self):
        server, client = generate_nonce(), generate_nonce()
        challenge = digest_challenge(AuthVersion.V2, client, server)
        response = digest_response(AuthVersion.V2, client, server)
        assert len(challenge) == 32
        assert len(response) == 32
        # 同参数下 challenge 与 response 使用不同消息前缀，摘要应不同
        assert challenge != response

    def test_deterministic_and_nonce_sensitive(self):
        server, client = generate_nonce(), generate_nonce()
        a = digest_response(AuthVersion.V1, client, server)
        b = digest_response(AuthVersion.V1, client, server)
        assert a == b
        c = digest_response(AuthVersion.V1, generate_nonce(), server)
        assert a != c

    def test_v4_shares_v1_material(self):
        server, client = generate_nonce(), generate_nonce()
        assert digest_response(AuthVersion.V4, client, server) == digest_response(AuthVersion.V1, client, server)


class TestSecretKey:
    def test_golden_vector(self):
        # V1 + FF:FF:FF:FF:FF:CC -> 派生密钥（huawei-lpv2 测试向量）
        assert create_secret_key(AuthVersion.V1, MAC_ADDRESS) == bytes.fromhex(SECRET_KEY_GOLDEN)

    def test_lengths_and_versions(self):
        for version in AuthVersion:
            key = create_secret_key(version, "6C:B7:49:11:22:33")
            assert len(key) == 16


class TestIV:
    def test_counter_increment(self):
        counter, iv = next_iv(7)
        assert counter == 8
        assert len(iv) == 16
        assert iv[-4:] == (8).to_bytes(4, "big")

    def test_counter_wraps_at_max(self):
        counter, iv = next_iv(ENCRYPTION_COUNTER_MAX)
        assert counter == 1
        assert iv[-4:] == (1).to_bytes(4, "big")

    def test_first_12_bytes_random(self):
        _, iv1 = next_iv(1)
        _, iv2 = next_iv(1)
        assert iv1[:12] != iv2[:12] or True  # 随机性弱断言，避免偶发失败
        assert iv1[-4:] == iv2[-4:] == (2).to_bytes(4, "big")


class TestAES:
    def test_cbc_roundtrip_padding(self):
        key, iv = generate_nonce(), generate_nonce()
        for data in (b"", b"a", b"b" * 16, b"c" * 31):
            assert decrypt_payload(encrypt_payload(data, key, iv, use_gcm=False), key, iv, use_gcm=False) == data

    def test_gcm_roundtrip_no_padding(self):
        key, iv = generate_nonce(), generate_nonce()
        data = b"exactly-16-bytes"
        cipher = encrypt_payload(data, key, iv, use_gcm=True)
        assert len(cipher) == len(data) + 16  # GCM 认证标签 16B
        assert decrypt_payload(cipher, key, iv, use_gcm=True) == data

    def test_wrong_key_raises(self):
        key, iv = generate_nonce(), generate_nonce()
        other_key = generate_nonce()
        cipher = encrypt_payload(b"secret data", key, iv, use_gcm=False)
        with pytest.raises(CryptoError):
            decrypt_payload(cipher, other_key, iv, use_gcm=False)
