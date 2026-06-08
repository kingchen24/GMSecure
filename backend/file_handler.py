"""
安全文件传输处理器
- 整合 SM2/SM3/SM4 模块
- 实现端到端安全文件传输流程
- 签名验签与完整性校验
"""

import os
import json
import base64
import time
from datetime import datetime
from typing import Optional, Dict, List, Tuple

from sm2_module import SM2Module
from sm3_module import SM3Module
from sm4_module import SM4Module
from key_manager import KeyLifecycleManager, KeyRecord, KeyType, KeyStatus


class SecureFileHandler:
    """安全文件传输处理器"""

    def __init__(self, key_manager: KeyLifecycleManager,
                 upload_dir: str, encrypted_dir: str):
        self.key_mgr = key_manager
        self.upload_dir = upload_dir
        self.encrypted_dir = encrypted_dir
        self.sm2 = SM2Module()
        self.sm3 = SM3Module()
        self.sm4 = SM4Module()

        os.makedirs(upload_dir, exist_ok=True)
        os.makedirs(encrypted_dir, exist_ok=True)

    # ==================== 签名验签 ====================

    def sign_file(self, filepath: str, sm2_key_id: str) -> dict:
        """
        对文件进行 SM2 签名
        返回: {
            "signature_b64": "签名",
            "digest_b64": "SM3摘要",
            "public_key_hex": "签名公钥",
            "key_id": "密钥ID",
            "filename": "文件名",
            "timestamp": "时间戳"
        }
        """
        keypair = self.key_mgr.get_sm2_keypair(sm2_key_id)
        if keypair is None:
            raise ValueError(f"签名密钥 {sm2_key_id} 无效")

        with open(filepath, 'rb') as f:
            data = f.read()

        # 计算 SM3 摘要
        digest = self.sm3.hash(data)
        digest_b64 = base64.b64encode(digest).decode()

        # 对摘要进行 SM2 签名
        signature = self.sm2.sign_base64(keypair.private_key_hex, digest)

        return {
            "signature_b64": signature,
            "digest_b64": digest_b64,
            "public_key_hex": keypair.public_key_hex,
            "key_id": sm2_key_id,
            "filename": os.path.basename(filepath),
            "timestamp": datetime.now().isoformat()
        }

    def verify_signature(self, filepath: str, sign_info: dict) -> dict:
        """
        验证文件签名
        参数:
            filepath: 待验证文件
            sign_info: sign_file 返回的签名信息
        返回: {
            "valid": True/False,
            "digest_match": True/False,
            "computed_digest_b64": "计算摘要",
            "details": "详细信息"
        }
        """
        with open(filepath, 'rb') as f:
            data = f.read()

        computed_digest = self.sm3.hash(data)
        computed_digest_b64 = base64.b64encode(computed_digest).decode()
        expected_digest_b64 = sign_info["digest_b64"]

        # 摘要一致性校验
        import hmac as hmac_mod
        digest_match = hmac_mod.compare_digest(computed_digest_b64, expected_digest_b64)

        # SM2 签名验证
        sig_valid = self.sm2.verify_base64(
            sign_info["public_key_hex"],
            computed_digest,
            sign_info["signature_b64"]
        ) if digest_match else False

        details = []
        if digest_match:
            details.append("SM3摘要校验通过")
        else:
            details.append("SM3摘要校验失败 - 文件可能被篡改")
        if sig_valid:
            details.append("SM2签名验证通过 - 身份认证成功")
        else:
            details.append("SM2签名验证失败 - 身份不可信")

        return {
            "valid": digest_match and sig_valid,
            "digest_match": digest_match,
            "signature_valid": sig_valid,
            "computed_digest_b64": computed_digest_b64,
            "expected_digest_b64": expected_digest_b64,
            "details": "; ".join(details)
        }

    # ==================== 端到端加密传输 ====================

    def encrypt_file_for_transfer(self, filepath: str,
                                  sm4_key_id: str,
                                  signer_sm2_key_id: str = None) -> dict:
        """
        加密文件用于安全传输(端到端)
        流程:
        1. SM4 加密文件内容
        2. SM3 计算原始文件摘要
        3. SM2 对摘要签名(可选)
        返回: 包含加密文件路径和所有元数据的字典
        """
        filename = os.path.basename(filepath)
        enc_filename = f"enc_{int(time.time())}_{filename}"
        enc_path = os.path.join(self.encrypted_dir, enc_filename)

        # SM4 加密
        sm4_key = self.key_mgr.get_sm4_key(sm4_key_id)
        if sm4_key is None:
            raise ValueError(f"SM4密钥 {sm4_key_id} 无效")

        key, iv, integrity_b64 = self.sm4.encrypt_file(
            filepath, enc_path, sm4_key, mode="CBC"
        )

        result = {
            "encrypted_file": enc_path,
            "encrypted_filename": enc_filename,
            "original_filename": filename,
            "key_id": sm4_key_id,
            "key_b64": base64.b64encode(key).decode(),
            "iv_b64": base64.b64encode(iv).decode(),
            "integrity_b64": integrity_b64,
            "mode": "CBC",
            "timestamp": datetime.now().isoformat()
        }

        # 可选: SM2签名
        if signer_sm2_key_id:
            sign_info = self.sign_file(filepath, signer_sm2_key_id)
            result["signature"] = sign_info

        return result

    def decrypt_transferred_file(self, enc_filepath: str,
                                 transfer_package: dict,
                                 output_dir: str) -> dict:
        """
        解密传输的文件并验证完整性
        流程:
        1. SM4 解密
        2. SM3 完整性校验
        3. SM2 签名验证(如有)
        返回: {
            "output_path": "解密文件路径",
            "integrity_ok": True/False,
            "signature_ok": True/False/None,
            "details": "详细信息"
        }
        """
        # SM4 解密
        key = base64.b64decode(transfer_package["key_b64"])
        iv = base64.b64decode(transfer_package.get("iv_b64", ""))
        mode = transfer_package.get("mode", "CBC")
        expected_hash = transfer_package.get("integrity_b64")

        output_path = os.path.join(
            output_dir, transfer_package.get("original_filename", "decrypted_file")
        )

        integrity_ok = True
        signature_ok = None
        details = []

        try:
            self.sm4.decrypt_file(
                enc_filepath, output_path, key, iv, mode, expected_hash
            )
            details.append("SM4解密成功")
            details.append("SM3完整性校验通过")
        except ValueError as e:
            integrity_ok = False
            details.append(f"完整性校验失败: {e}")

        # SM2 签名验证
        if transfer_package.get("signature"):
            sign_info = transfer_package["signature"]
            ver_result = self.verify_signature(output_path, sign_info)
            signature_ok = ver_result["valid"]
            details.append(f"签名验证: {ver_result['details']}")

        return {
            "output_path": output_path,
            "integrity_ok": integrity_ok,
            "signature_ok": signature_ok,
            "details": "; ".join(details),
            "all_ok": integrity_ok and (signature_ok is None or signature_ok)
        }

    # ==================== 完整性校验 ====================

    def compute_file_checksum(self, filepath: str) -> dict:
        """
        计算文件 SM3 校验和
        """
        digest = self.sm3.hash_file(filepath)
        return {
            "filename": os.path.basename(filepath),
            "digest_b64": base64.b64encode(digest).decode(),
            "digest_hex": digest.hex(),
            "filesize": os.path.getsize(filepath),
            "timestamp": datetime.now().isoformat()
        }

    def verify_file_checksum(self, filepath: str,
                             expected_digest_b64: str) -> bool:
        """
        验证文件 SM3 校验和
        """
        return self.sm3.verify_file_integrity_base64(filepath, expected_digest_b64)

    # ==================== 批量操作 ====================

    def batch_encrypt(self, filepaths: List[str],
                      sm4_key_id: str,
                      signer_sm2_key_id: str = None) -> List[dict]:
        """批量加密文件"""
        results = []
        for fp in filepaths:
            try:
                result = self.encrypt_file_for_transfer(fp, sm4_key_id, signer_sm2_key_id)
                results.append({"file": fp, "success": True, "data": result})
            except Exception as e:
                results.append({"file": fp, "success": False, "error": str(e)})
        return results

    def batch_verify(self, verification_tasks: List[dict]) -> List[dict]:
        """批量验证文件"""
        results = []
        for task in verification_tasks:
            try:
                result = self.verify_signature(task["filepath"], task["sign_info"])
                results.append(result)
            except Exception as e:
                results.append({"file": task.get("filepath"), "error": str(e)})
        return results
