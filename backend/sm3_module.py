"""
SM3 消息摘要与完整性校验模块
- 基于 SM3 密码杂凑算法 (gmssl.sm3)
- 实现文件摘要、数据完整性校验、HMAC-SM3 消息认证码功能
- gmssl.sm3_hash 返回 hex 字符串，本模块统一封装返回 bytes
"""

import hmac as _hmac
import os
import base64
from gmssl import sm3, func
from typing import Optional


class SM3Module:
    """SM3 消息摘要与完整性校验模块"""

    # SM3 输出长度: 256位(32字节), hex: 64字符
    DIGEST_SIZE = 32

    # ==================== 消息摘要 ====================

    @staticmethod
    def hash(data: bytes) -> bytes:
        """
        计算 SM3 消息摘要
        gmssl.sm3_hash 返回 hex 字符串，转换为 bytes
        """
        hex_str = sm3.sm3_hash(func.bytes_to_list(data))
        return bytes.fromhex(hex_str)

    @staticmethod
    def hash_hex(data: bytes) -> str:
        """计算 SM3 摘要返回十六进制字符串"""
        return sm3.sm3_hash(func.bytes_to_list(data))

    @staticmethod
    def hash_base64(data: bytes) -> str:
        """计算 SM3 摘要返回 Base64 字符串"""
        return base64.b64encode(SM3Module.hash(data)).decode('utf-8')

    # ==================== 文件摘要 ====================

    @staticmethod
    def hash_file(filepath: str, chunk_size: int = 8192) -> bytes:
        """分块读取并计算文件 SM3 摘要"""
        with open(filepath, 'rb') as f:
            data = f.read()
        return SM3Module.hash(data)

    @staticmethod
    def hash_file_base64(filepath: str) -> str:
        return base64.b64encode(SM3Module.hash_file(filepath)).decode('utf-8')

    @staticmethod
    def hash_file_hex(filepath: str) -> str:
        with open(filepath, 'rb') as f:
            data = f.read()
        return SM3Module.hash_hex(data)

    # ==================== 完整性校验 ====================

    @staticmethod
    def verify_integrity(data: bytes, expected_hash: bytes) -> bool:
        computed = SM3Module.hash(data)
        return _hmac.compare_digest(computed, expected_hash)

    @staticmethod
    def verify_integrity_hex(data: bytes, expected_hash_hex: str) -> bool:
        computed_hex = SM3Module.hash_hex(data)
        return _hmac.compare_digest(
            computed_hex.lower(), expected_hash_hex.lower()
        )

    @staticmethod
    def verify_file_integrity(filepath: str, expected_hash: bytes) -> bool:
        computed = SM3Module.hash_file(filepath)
        return _hmac.compare_digest(computed, expected_hash)

    @staticmethod
    def verify_file_integrity_base64(filepath: str, expected_hash_b64: str) -> bool:
        expected = base64.b64decode(expected_hash_b64)
        return SM3Module.verify_file_integrity(filepath, expected)

    # ==================== HMAC-SM3 ====================

    @staticmethod
    def hmac_hash(key: bytes, data: bytes) -> bytes:
        """HMAC-SM3 消息认证码"""
        block_size = 64
        if len(key) > block_size:
            key = SM3Module.hash(key)
        if len(key) < block_size:
            key = key + b'\x00' * (block_size - len(key))
        o_key_pad = bytes(x ^ 0x5c for x in key)
        i_key_pad = bytes(x ^ 0x36 for x in key)
        inner = SM3Module.hash(i_key_pad + data)
        return SM3Module.hash(o_key_pad + inner)

    @staticmethod
    def verify_hmac(key: bytes, data: bytes, expected: bytes) -> bool:
        computed = SM3Module.hmac_hash(key, data)
        return _hmac.compare_digest(computed, expected)


def sm3_file_checksum(filepath: str) -> str:
    return SM3Module.hash_file_base64(filepath)

def sm3_compare_files(f1: str, f2: str) -> bool:
    return SM3Module.verify_file_integrity(f1, SM3Module.hash_file(f2))
