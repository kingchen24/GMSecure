"""
SM4 文件加解密模块
- 基于 SM4 分组密码算法
- 支持 ECB/CBC 模式
- 实现端到端文件加解密传输
"""

import os
import base64
from gmssl import sm4, sm3, func
from typing import Tuple


class SM4Module:
    """SM4 文件加解密模块"""

    # SM4 密钥长度: 128位(16字节)
    KEY_SIZE = 16
    # SM4 分组长度: 128位(16字节)
    BLOCK_SIZE = 16

    # ==================== 密钥管理 ====================

    @staticmethod
    def generate_key() -> bytes:
        """
        生成随机 SM4 密钥
        返回: 16字节随机密钥
        """
        return os.urandom(SM4Module.KEY_SIZE)

    @staticmethod
    def generate_key_hex() -> str:
        """生成随机 SM4 密钥(十六进制)"""
        return SM4Module.generate_key().hex()

    @staticmethod
    def generate_iv() -> bytes:
        """
        生成随机初始化向量(IV)
        返回: 16字节随机IV
        """
        return os.urandom(SM4Module.BLOCK_SIZE)

    @staticmethod
    def derive_key_from_password(password: str, salt: bytes = None) -> Tuple[bytes, bytes]:
        """
        从密码派生 SM4 密钥(使用 SM3 作为 KDF)
        参数:
            password: 用户密码
            salt: 盐值, 若为None则随机生成
        返回: (派生密钥, 盐值)
        """
        if salt is None:
            salt = os.urandom(16)

        # 使用 PBKDF2 风格的密钥派生, SM3 作为伪随机函数
        derived = password.encode('utf-8') + salt
        # 多轮哈希增强安全性
        key_material = derived
        for _ in range(10000):
            key_material = sm3.sm3_hash(func.bytes_to_list(key_material + salt))
            key_material = bytes.fromhex(key_material)

        return key_material[:SM4Module.KEY_SIZE], salt

    # ==================== SM4 加密核心 ====================

    @staticmethod
    def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
        """PKCS#7 填充"""
        padding_len = block_size - (len(data) % block_size)
        return data + bytes([padding_len] * padding_len)

    @staticmethod
    def _pkcs7_unpad(data: bytes) -> bytes:
        """PKCS#7 去填充"""
        padding_len = data[-1]
        if padding_len > len(data) or padding_len == 0:
            raise ValueError("无效的PKCS#7填充")
        # 验证填充
        for i in range(1, padding_len + 1):
            if data[-i] != padding_len:
                raise ValueError("PKCS#7填充验证失败")
        return data[:-padding_len]

    @staticmethod
    def encrypt_ecb(key: bytes, plaintext: bytes) -> bytes:
        """
        SM4-ECB 模式加密
        参数:
            key: 16字节密钥
            plaintext: 明文数据
        返回: 密文
        """
        padded_data = SM4Module._pkcs7_pad(plaintext)
        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key, sm4.SM4_ENCRYPT)
        ciphertext = crypt_sm4.crypt_ecb(padded_data)
        return ciphertext

    @staticmethod
    def decrypt_ecb(key: bytes, ciphertext: bytes) -> bytes:
        """
        SM4-ECB 模式解密
        参数:
            key: 16字节密钥
            ciphertext: 密文
        返回: 明文
        """
        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key, sm4.SM4_DECRYPT)
        padded_plaintext = crypt_sm4.crypt_ecb(ciphertext)
        return SM4Module._pkcs7_unpad(padded_plaintext)

    @staticmethod
    def encrypt_cbc(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
        """
        SM4-CBC 模式加密
        参数:
            key: 16字节密钥
            iv: 16字节初始化向量
            plaintext: 明文数据
        返回: 密文
        """
        padded_data = SM4Module._pkcs7_pad(plaintext)
        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key, sm4.SM4_ENCRYPT)
        ciphertext = crypt_sm4.crypt_cbc(iv, padded_data)
        return ciphertext

    @staticmethod
    def decrypt_cbc(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
        """
        SM4-CBC 模式解密
        参数:
            key: 16字节密钥
            iv: 16字节初始化向量
            ciphertext: 密文
        返回: 明文
        """
        crypt_sm4 = sm4.CryptSM4()
        crypt_sm4.set_key(key, sm4.SM4_DECRYPT)
        padded_plaintext = crypt_sm4.crypt_cbc(iv, ciphertext)
        return SM4Module._pkcs7_unpad(padded_plaintext)

    # ==================== 文件加密 ====================

    @staticmethod
    def encrypt_file(input_path: str, output_path: str, 
                     key: bytes = None, mode: str = "CBC") -> Tuple[bytes, bytes, str]:
        """
        加密文件
        参数:
            input_path: 输入文件路径
            output_path: 输出文件路径
            key: SM4密钥, 若为None则自动生成
            mode: 加密模式 "CBC" 或 "ECB"
        返回: (密钥, IV, Base64编码的SM3完整性校验值)
        """
        if key is None:
            key = SM4Module.generate_key()

        iv = b''
        if mode.upper() == "CBC":
            iv = SM4Module.generate_iv()

        with open(input_path, 'rb') as f:
            plaintext = f.read()

        # 加密
        if mode.upper() == "CBC":
            ciphertext = SM4Module.encrypt_cbc(key, iv, plaintext)
        else:
            ciphertext = SM4Module.encrypt_ecb(key, plaintext)

        # 写入加密文件
        with open(output_path, 'wb') as f:
            f.write(ciphertext)

        # 计算原始文件的SM3摘要用于完整性校验
        original_hash = sm3.sm3_hash(func.bytes_to_list(plaintext))
        integrity_b64 = base64.b64encode(bytes.fromhex(original_hash)).decode()

        return key, iv, integrity_b64

    @staticmethod
    def decrypt_file(input_path: str, output_path: str,
                     key: bytes, iv: bytes = b'',
                     mode: str = "CBC",
                     expected_hash_b64: str = None) -> bool:
        """
        解密文件并验证完整性
        参数:
            input_path: 加密文件路径
            output_path: 解密输出路径
            key: SM4密钥
            iv: 初始化向量(CBC模式必需)
            mode: 解密模式
            expected_hash_b64: 预期SM3摘要(Base64, 用于完整性校验)
        返回: True解密成功且完整性校验通过, False完整性校验失败
        """
        with open(input_path, 'rb') as f:
            ciphertext = f.read()

        # 解密
        if mode.upper() == "CBC":
            plaintext = SM4Module.decrypt_cbc(key, iv, ciphertext)
        else:
            plaintext = SM4Module.decrypt_ecb(key, ciphertext)

        # 完整性校验
        if expected_hash_b64:
            computed_hash_hex = sm3.sm3_hash(func.bytes_to_list(plaintext))
            computed_hash_b64 = base64.b64encode(
                bytes.fromhex(computed_hash_hex)
            ).decode()
            if not (computed_hash_b64 == expected_hash_b64):
                raise ValueError(
                    f"[SM4] 完整性校验失败! 文件可能被篡改。\n"
                    f"预期: {expected_hash_b64[:32]}...\n"
                    f"实际: {computed_hash_b64[:32]}..."
                )

        with open(output_path, 'wb') as f:
            f.write(plaintext)

        return True

    # ==================== 综合安全传输封装 ====================

    @staticmethod
    def encrypt_file_with_metadata(input_path: str, output_path: str,
                                   key: bytes = None) -> dict:
        """
        加密文件并返回包含加密元数据的字典
        用于网络传输场景
        返回: {
            "key_b64": "Base64密钥",
            "iv_b64": "Base64 IV",
            "integrity_b64": "Base64完整性校验值",
            "original_name": "原始文件名",
            "mode": "CBC"
        }
        """
        import os as _os
        key, iv, integrity_b64 = SM4Module.encrypt_file(
            input_path, output_path, key, mode="CBC"
        )
        return {
            "key_b64": base64.b64encode(key).decode(),
            "iv_b64": base64.b64encode(iv).decode() if iv else "",
            "integrity_b64": integrity_b64,
            "original_name": _os.path.basename(input_path),
            "mode": "CBC"
        }

    @staticmethod
    def decrypt_file_with_metadata(input_path: str, output_dir: str,
                                   metadata: dict) -> str:
        """
        使用元数据解密文件
        参数:
            input_path: 加密文件路径
            output_dir: 输出目录
            metadata: encrypt_file_with_metadata 返回的元数据
        返回: 解密后的文件路径
        """
        import os as _os
        key = base64.b64decode(metadata["key_b64"])
        iv = base64.b64decode(metadata["iv_b64"]) if metadata.get("iv_b64") else b''
        mode = metadata.get("mode", "CBC")
        expected_hash = metadata.get("integrity_b64")

        output_path = _os.path.join(output_dir, metadata.get("original_name", "decrypted_file"))
        SM4Module.decrypt_file(input_path, output_path, key, iv, mode, expected_hash)
        return output_path
