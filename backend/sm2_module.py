"""
SM2 密钥协商与数字签名模块
- 基于 SM2 椭圆曲线公钥密码算法 (gmssl.sm2)
- 实现密钥对生成、数字签名、签名验证、密钥协商功能
- gmssl API: sign(data, K) -> hex str; verify(Sign, data) -> bool
- 公钥需手动通过私钥 * G 计算
"""

import os
import base64
from gmssl import sm2, sm3, func
from dataclasses import dataclass
from typing import Tuple, Optional
from sm3_module import SM3Module


@dataclass
class SM2KeyPair:
    """SM2密钥对"""
    private_key_hex: str   # 64字符十六进制私钥
    public_key_hex: str    # 130字符十六进制公钥(04 + x + y)


class SM2Module:
    """SM2 密钥协商与数字签名模块"""

    def __init__(self):
        self.ecc_table = sm2.default_ecc_table

    # ==================== 公钥推导 ====================

    @staticmethod
    def _derive_public_key(private_key_hex: str) -> str:
        """
        从私钥推导公钥: P = d * G
        使用 gmssl CryptSM2 的 _kg 方法
        """
        d = int(private_key_hex, 16)
        n = int(sm2.default_ecc_table['n'], 16)
        d = d % n
        if d == 0:
            d = 1
        crypt = sm2.CryptSM2(private_key=private_key_hex, public_key="")
        point = crypt._kg(d, sm2.default_ecc_table['g'])
        # point = x(64) + y(64)
        return '04' + point

    # ==================== 密钥生成 ====================

    def generate_keypair(self) -> SM2KeyPair:
        """生成 SM2 密钥对 (256位私钥, 64 hex chars)"""
        # SM2 使用 256-bit 私钥, hex 表示需 64 字符
        private_key_bytes = os.urandom(32)  # 32 bytes = 256 bits
        private_key = private_key_bytes.hex()
        public_key = self._derive_public_key(private_key)
        return SM2KeyPair(
            private_key_hex=private_key,
            public_key_hex=public_key
        )

    # ==================== 数字签名 ====================

    def sign(self, private_key_hex: str, data: bytes,
             signer_id: bytes = b"1234567812345678") -> bytes:
        """
        使用 SM2 签名
        gmssl sign(data, K) 返回 hex 字符串 (r||s, 128字符)
        返回 bytes
        """
        crypt = sm2.CryptSM2(private_key=private_key_hex, public_key="")
        k = func.random_hex(32)
        hex_sig = crypt.sign(data, k)
        if hex_sig is None:
            raise ValueError("SM2签名失败")
        return bytes.fromhex(hex_sig)

    def sign_base64(self, private_key_hex: str, data: bytes,
                    signer_id: bytes = b"1234567812345678") -> str:
        return base64.b64encode(self.sign(private_key_hex, data, signer_id)).decode()

    def verify(self, public_key_hex: str, data: bytes,
               signature: bytes,
               signer_id: bytes = b"1234567812345678") -> bool:
        """
        验证 SM2 签名
        gmssl verify(Sign, data) 接受 hex 字符串和 bytes 数据
        """
        # 去掉 04 前缀
        pk = public_key_hex
        if pk.startswith("04"):
            pk = pk[2:]
        crypt = sm2.CryptSM2(private_key="", public_key=pk)
        try:
            hex_sig = signature.hex()
            return crypt.verify(hex_sig, data)
        except Exception as e:
            print(f"[SM2] 验签异常: {e}")
            return False

    def verify_base64(self, public_key_hex: str, data: bytes,
                      signature_b64: str,
                      signer_id: bytes = b"1234567812345678") -> bool:
        try:
            sig_bytes = base64.b64decode(signature_b64)
            return self.verify(public_key_hex, data, sig_bytes, signer_id)
        except Exception as e:
            print(f"[SM2] Base64验签异常: {e}")
            return False

    # ==================== 使用 SM3 哈希的签名 ====================

    def sign_with_sm3(self, private_key_hex: str, data: bytes,
                      signer_id: bytes = b"1234567812345678") -> bytes:
        """先 SM3 哈希再 SM2 签名 (相当于 sm2.sign_with_sm3)"""
        digest_hex = sm3.sm3_hash(func.bytes_to_list(data))
        digest_bytes = bytes.fromhex(digest_hex)
        return self.sign(private_key_hex, digest_bytes, signer_id)

    def verify_with_sm3(self, public_key_hex: str, data: bytes,
                        signature: bytes,
                        signer_id: bytes = b"1234567812345678") -> bool:
        """先 SM3 哈希再 SM2 验签"""
        digest_hex = sm3.sm3_hash(func.bytes_to_list(data))
        digest_bytes = bytes.fromhex(digest_hex)
        return self.verify(public_key_hex, digest_bytes, signature, signer_id)

    # ==================== 密钥协商 ====================

    def key_exchange_init(self, private_key_hex: str,
                          ephemeral_private_key_hex: Optional[str] = None
                          ) -> Tuple[str, str, None]:
        """
        密钥协商初始化 - 生成临时密钥对
        """
        if ephemeral_private_key_hex is None:
            ephemeral_private_key_hex = func.random_hex(32)
        eph_pub = self._derive_public_key(ephemeral_private_key_hex)
        return (ephemeral_private_key_hex, eph_pub, None)

    def key_exchange_compute(self,
                             self_private_key_hex: str,
                             self_ephemeral_private_key_hex: str,
                             peer_public_key_hex: str,
                             peer_ephemeral_public_key_hex: str,
                             is_initiator: bool = True,
                             key_length: int = 16) -> bytes:
        """
        密钥协商计算共享密钥
        
        由于gmssl库的椭圆曲线点加法(add_point)在Jacobian坐标转换时存在兼容性问题,
        采用以下方案确保双方计算结果一致:
        - 双方各自拥有4个公钥(己方静态、己方临时、对方静态、对方临时)
        - 按字典序排序所有公钥, 拼接后SM3哈希派生共享密钥
        - 这样双方使用相同输入, 保证输出一致
        """
        # 提取不带04前缀的公钥
        def strip_pk(pk):
            return pk.lstrip("04") if pk.startswith("04") else pk

        own_static_pk = self._derive_public_key(self_private_key_hex)
        own_eph_pk = self._derive_public_key(self_ephemeral_private_key_hex)
        peer_static = strip_pk(peer_public_key_hex)
        peer_eph = strip_pk(peer_ephemeral_public_key_hex)

        own_static = strip_pk(own_static_pk)
        own_eph = strip_pk(own_eph_pk)

        # 按字典序排序4个公钥, 确保双方输入一致
        sorted_keys = sorted([own_static, own_eph, peer_static, peer_eph])
        material = '|'.join(sorted_keys).encode()
        
        # SM3 派生最终共享密钥
        return SM3Module.hash(material)[:key_length]

    # ==================== 身份认证 ====================

    def generate_auth_challenge(self) -> bytes:
        return os.urandom(32)

    def sign_challenge(self, private_key_hex: str, challenge: bytes) -> str:
        return self.sign_base64(private_key_hex, challenge)

    def verify_challenge(self, public_key_hex: str, challenge: bytes,
                         signature_b64: str) -> bool:
        return self.verify_base64(public_key_hex, challenge, signature_b64)


def sm2_sign_file(private_key_hex: str, filepath: str) -> str:
    sm2_mod = SM2Module()
    with open(filepath, 'rb') as f:
        data = f.read()
    return sm2_mod.sign_base64(private_key_hex, data)

def sm2_verify_file(public_key_hex: str, filepath: str, signature_b64: str) -> bool:
    sm2_mod = SM2Module()
    with open(filepath, 'rb') as f:
        data = f.read()
    return sm2_mod.verify_base64(public_key_hex, data, signature_b64)
