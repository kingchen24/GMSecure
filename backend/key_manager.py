"""
密钥生命周期管理模块
- 密钥生成: 安全随机生成SM2/SM4密钥
- 密钥存储: 加密存储密钥文件，支持密码保护
- 密钥分发: 基于SM2密钥协商安全分发SM4会话密钥
- 密钥更新: 支持密钥轮换与版本管理
- 密钥销毁: 安全擦除密钥数据，防止恢复
"""

import os
import json
import time
import base64
import shutil
import hashlib
import struct
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Optional, Dict, List, Tuple
from datetime import datetime, timedelta

from sm2_module import SM2Module, SM2KeyPair
from sm3_module import SM3Module
from sm4_module import SM4Module


# ==================== 数据模型 ====================

class KeyStatus(Enum):
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"
    DESTROYED = "destroyed"


class KeyType(Enum):
    SM2_SIGN = "sm2_sign"
    SM2_KEYEXCH = "sm2_keyexch"
    SM4_SESSION = "sm4_session"
    SM4_FILE = "sm4_file"


@dataclass
class KeyRecord:
    key_id: str
    key_type: str
    key_data: str  # Base64编码的加密密钥数据
    status: str = KeyStatus.ACTIVE.value
    created_at: str = ""
    expires_at: str = ""
    updated_at: str = ""
    version: int = 1
    label: str = ""
    metadata: Dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "KeyRecord":
        return cls(**data)


# ==================== 密钥生命周期管理器 ====================

class KeyLifecycleManager:
    """密钥生命周期管理"""

    def __init__(self, storage_dir: str, master_password: str = None):
        self.storage_dir = storage_dir
        self._index_file = os.path.join(storage_dir, "key_index.json")
        self._master_key = None

        os.makedirs(storage_dir, exist_ok=True)

        # 初始化主密钥
        salt_file = os.path.join(storage_dir, ".salt")
        if os.path.exists(salt_file):
            with open(salt_file, 'rb') as f:
                salt = f.read()
        else:
            salt = os.urandom(16)
            with open(salt_file, 'wb') as f:
                f.write(salt)

        if master_password:
            self._master_key, _ = SM4Module.derive_key_from_password(master_password, salt)
        else:
            self._master_key = salt  # 降级: 使用盐值作为主密钥

        # 加载索引
        self._key_index: Dict[str, KeyRecord] = {}
        self._load_index()

    # ==================== 索引管理 ====================

    def _load_index(self):
        if not os.path.exists(self._index_file):
            return
        try:
            with open(self._index_file, 'rb') as f:
                raw = f.read()
            # 解码: IV(16) + 加密数据
            iv = raw[:16]
            encrypted = raw[16:]
            decrypted = SM4Module.decrypt_cbc(self._master_key, iv, encrypted)

            index_str = decrypted.decode('utf-8')
            data = json.loads(index_str)
            for kid, rec_data in data.get("keys", {}).items():
                self._key_index[kid] = KeyRecord.from_dict(rec_data)
        except Exception as e:
            print(f"[KeyMgr] 加载索引失败: {e}")
            self._key_index = {}

    def _save_index(self):
        data = json.dumps({
            "version": 1,
            "updated_at": datetime.now().isoformat(),
            "keys": {kid: rec.to_dict() for kid, rec in self._key_index.items()}
        }, ensure_ascii=False, indent=2)

        iv = SM4Module.generate_iv()
        encrypted = SM4Module.encrypt_cbc(
            self._master_key, iv, data.encode('utf-8')
        )
        with open(self._index_file, 'wb') as f:
            f.write(iv + encrypted)

    # ==================== 密钥存储 ====================

    def _store_key_file(self, key_id: str, key_bytes: bytes):
        """加密存储密钥到文件: IV(16) + 密文"""
        key_path = os.path.join(self.storage_dir, f"{key_id}.key")
        iv = SM4Module.generate_iv()
        encrypted = SM4Module.encrypt_cbc(self._master_key, iv, key_bytes)
        with open(key_path, 'wb') as f:
            f.write(iv + encrypted)

    def _load_key_file(self, key_id: str) -> Optional[bytes]:
        """从加密文件加载密钥"""
        key_path = os.path.join(self.storage_dir, f"{key_id}.key")
        if not os.path.exists(key_path):
            return None
        with open(key_path, 'rb') as f:
            raw = f.read()
        if len(raw) < 17:
            return None
        iv = raw[:16]
        encrypted = raw[16:]
        return SM4Module.decrypt_cbc(self._master_key, iv, encrypted)

    # ==================== 密钥生成 ====================

    def generate_sm2_keypair(self, label: str = "",
                             validity_days: int = 365,
                             key_type: str = KeyType.SM2_SIGN.value) -> KeyRecord:
        sm2_mod = SM2Module()
        keypair = sm2_mod.generate_keypair()
        key_id = self._generate_key_id("SM2")
        now = datetime.now()
        expires = now + timedelta(days=validity_days)

        key_data = json.dumps({
            "private_key_hex": keypair.private_key_hex,
            "public_key_hex": keypair.public_key_hex
        }).encode('utf-8')

        record = KeyRecord(
            key_id=key_id,
            key_type=key_type,
            key_data=base64.b64encode(key_data).decode(),
            status=KeyStatus.ACTIVE.value,
            created_at=now.isoformat(),
            expires_at=expires.isoformat(),
            updated_at=now.isoformat(),
            version=1,
            label=label,
            metadata={"validity_days": validity_days}
        )

        self._store_key_file(key_id, key_data)
        self._key_index[key_id] = record
        self._save_index()
        return record

    def generate_sm4_key(self, label: str = "",
                         validity_hours: int = 24,
                         key_type: str = KeyType.SM4_SESSION.value) -> KeyRecord:
        key = SM4Module.generate_key()
        key_id = self._generate_key_id("SM4")
        now = datetime.now()
        expires = now + timedelta(hours=validity_hours)

        record = KeyRecord(
            key_id=key_id,
            key_type=key_type,
            key_data=base64.b64encode(key).decode(),
            status=KeyStatus.ACTIVE.value,
            created_at=now.isoformat(),
            expires_at=expires.isoformat(),
            updated_at=now.isoformat(),
            version=1,
            label=label,
            metadata={"validity_hours": validity_hours}
        )

        self._store_key_file(key_id, key)
        self._key_index[key_id] = record
        self._save_index()
        return record

    # ==================== 密钥获取 ====================

    def get_key_record(self, key_id: str) -> Optional[KeyRecord]:
        record = self._key_index.get(key_id)
        if record is None:
            return None
        if record.status == KeyStatus.ACTIVE.value and record.expires_at:
            try:
                if datetime.fromisoformat(record.expires_at) < datetime.now():
                    record.status = KeyStatus.EXPIRED.value
                    self._save_index()
            except Exception:
                pass
        return record

    def get_sm2_keypair(self, key_id: str) -> Optional[SM2KeyPair]:
        record = self.get_key_record(key_id)
        if record is None or record.status != KeyStatus.ACTIVE.value:
            return None
        key_data = self._load_key_file(key_id)
        if key_data is None:
            return None
        try:
            data = json.loads(key_data.decode('utf-8'))
            return SM2KeyPair(
                private_key_hex=data["private_key_hex"],
                public_key_hex=data["public_key_hex"]
            )
        except Exception:
            return None

    def get_sm4_key(self, key_id: str) -> Optional[bytes]:
        record = self.get_key_record(key_id)
        if record is None or record.status != KeyStatus.ACTIVE.value:
            return None
        return self._load_key_file(key_id)

    def get_active_keys(self, key_type: str = None) -> List[KeyRecord]:
        result = []
        for rec in self._key_index.values():
            if key_type and rec.key_type != key_type:
                continue
            if rec.status == KeyStatus.ACTIVE.value:
                result.append(rec)
        return result

    def list_all_keys(self) -> List[KeyRecord]:
        return list(self._key_index.values())

    # ==================== 密钥分发 ====================

    def distribute_sm4_key(self, sm4_key_id: str,
                           recipient_public_key_hex: str,
                           sender_sm2_key_id: str) -> dict:
        sm4_key = self.get_sm4_key(sm4_key_id)
        if sm4_key is None:
            raise ValueError(f"SM4密钥 {sm4_key_id} 无效")

        sender_keypair = self.get_sm2_keypair(sender_sm2_key_id)
        if sender_keypair is None:
            raise ValueError(f"发送方SM2密钥 {sender_sm2_key_id} 无效")

        sm2_mod = SM2Module()

        # 使用接收方公钥加密
        r_pk = recipient_public_key_hex
        if r_pk.startswith("04"):
            r_pk = r_pk[2:]
        sender_crypt = sm2.CryptSM2(
            private_key=sender_keypair.private_key_hex, public_key=r_pk
        )
        encrypted_key = sender_crypt.encrypt(sm4_key)

        # 发送方签名
        signature = sm2_mod.sign(sender_keypair.private_key_hex, encrypted_key)

        return {
            "encrypted_key_b64": base64.b64encode(encrypted_key).decode(),
            "signature_b64": base64.b64encode(signature).decode(),
            "sender_public_key_hex": sender_keypair.public_key_hex,
            "key_id": sm4_key_id
        }

    def receive_distributed_key(self, package: dict,
                                recipient_sm2_key_id: str) -> bytes:
        recipient_keypair = self.get_sm2_keypair(recipient_sm2_key_id)
        if recipient_keypair is None:
            raise ValueError(f"接收方SM2密钥 {recipient_sm2_key_id} 无效")

        encrypted_key = base64.b64decode(package["encrypted_key_b64"])
        signature = base64.b64decode(package["signature_b64"])

        sm2_mod = SM2Module()
        is_valid = sm2_mod.verify(
            package["sender_public_key_hex"], encrypted_key, signature
        )
        if not is_valid:
            raise ValueError("密钥分发包签名验证失败!")

        # 使用接收方私钥解密
        recipient_crypt = sm2.CryptSM2(
            private_key=recipient_keypair.private_key_hex, public_key=""
        )
        sm4_key = recipient_crypt.decrypt(encrypted_key)

        # 存储
        key_id = f"RECV_{package['key_id']}"
        self._store_key_file(key_id, sm4_key)
        record = KeyRecord(
            key_id=key_id,
            key_type=KeyType.SM4_SESSION.value,
            key_data=base64.b64encode(sm4_key).decode(),
            status=KeyStatus.ACTIVE.value,
            created_at=datetime.now().isoformat(),
            label=f"接收会话密钥(from {package['sender_public_key_hex'][:16]}...)"
        )
        self._key_index[key_id] = record
        self._save_index()
        return sm4_key

    # ==================== 密钥更新 ====================

    def rotate_key(self, old_key_id: str) -> Optional[KeyRecord]:
        old_record = self.get_key_record(old_key_id)
        if old_record is None:
            return None
        self._revoke_key(old_key_id, "密钥轮换")
        if old_record.key_type.startswith("sm2"):
            return self.generate_sm2_keypair(
                label=f"{old_record.label} (轮换)",
                validity_days=old_record.metadata.get("validity_days", 365),
                key_type=old_record.key_type
            )
        elif old_record.key_type.startswith("sm4"):
            return self.generate_sm4_key(
                label=f"{old_record.label} (轮换)",
                validity_hours=old_record.metadata.get("validity_hours", 24),
                key_type=old_record.key_type
            )
        return None

    # ==================== 吊销/销毁 ====================

    def _revoke_key(self, key_id: str, reason: str = ""):
        record = self._key_index.get(key_id)
        if record:
            record.status = KeyStatus.REVOKED.value
            record.updated_at = datetime.now().isoformat()
            record.metadata["revoke_reason"] = reason
            self._save_index()

    def revoke_key(self, key_id: str, reason: str = "") -> bool:
        if key_id not in self._key_index:
            return False
        self._revoke_key(key_id, reason)
        return True

    def destroy_key(self, key_id: str) -> bool:
        if key_id not in self._key_index:
            return False
        key_path = os.path.join(self.storage_dir, f"{key_id}.key")
        if os.path.exists(key_path):
            size = os.path.getsize(key_path)
            for _ in range(3):
                with open(key_path, 'wb') as f:
                    f.write(os.urandom(size))
            os.remove(key_path)
        record = self._key_index[key_id]
        record.status = KeyStatus.DESTROYED.value
        record.key_data = ""
        record.updated_at = datetime.now().isoformat()
        record.metadata["destroyed_at"] = datetime.now().isoformat()
        self._save_index()
        return True

    # ==================== 导出/导入 ====================

    def export_public_key(self, key_id: str) -> Optional[str]:
        record = self.get_key_record(key_id)
        if record is None or not record.key_type.startswith("sm2"):
            return None
        key_data = self._load_key_file(key_id)
        if key_data is None:
            return None
        data = json.loads(key_data.decode('utf-8'))
        return data.get("public_key_hex")

    def export_key_backup(self, key_id: str, backup_password: str) -> Optional[str]:
        record = self.get_key_record(key_id)
        if record is None:
            return None
        key_data = self._load_key_file(key_id)
        if key_data is None:
            return None

        backup_key, salt = SM4Module.derive_key_from_password(backup_password)
        backup_json = json.dumps({
            "key_id": key_id,
            "key_type": record.key_type,
            "key_data_b64": base64.b64encode(key_data).decode(),
            "created_at": record.created_at,
            "label": record.label,
            "version": record.version
        }).encode('utf-8')

        iv = SM4Module.generate_iv()
        encrypted = SM4Module.encrypt_cbc(backup_key, iv, backup_json)
        return base64.b64encode(salt + iv + encrypted).decode()

    def import_key_backup(self, backup_b64: str,
                          backup_password: str) -> Optional[KeyRecord]:
        try:
            raw = base64.b64decode(backup_b64)
            salt = raw[:16]
            iv = raw[16:32]
            encrypted = raw[32:]

            backup_key, _ = SM4Module.derive_key_from_password(backup_password, salt)
            decrypted = SM4Module.decrypt_cbc(backup_key, iv, encrypted)
            data = json.loads(decrypted.decode('utf-8'))

            key_data = base64.b64decode(data["key_data_b64"])
            key_id = data["key_id"]
            if key_id in self._key_index:
                key_id = self._generate_key_id(
                    data["key_type"][:3].upper()
                )

            self._store_key_file(key_id, key_data)
            record = KeyRecord(
                key_id=key_id,
                key_type=data["key_type"],
                key_data=base64.b64encode(key_data).decode(),
                status=KeyStatus.ACTIVE.value,
                created_at=data.get("created_at", datetime.now().isoformat()),
                label=f"{data.get('label', '')} (从备份恢复)",
                version=data.get("version", 1),
                metadata={"imported": True, "original_id": data["key_id"]}
            )
            self._key_index[key_id] = record
            self._save_index()
            return record
        except Exception as e:
            print(f"[KeyMgr] 导入备份失败: {e}")
            return None

    # ==================== 工具 ====================

    def check_and_expire_keys(self) -> List[str]:
        expired = []
        now = datetime.now()
        for kid, rec in self._key_index.items():
            if rec.status == KeyStatus.ACTIVE.value and rec.expires_at:
                try:
                    if datetime.fromisoformat(rec.expires_at) < now:
                        rec.status = KeyStatus.EXPIRED.value
                        rec.updated_at = now.isoformat()
                        expired.append(kid)
                except Exception:
                    pass
        if expired:
            self._save_index()
        return expired

    @staticmethod
    def _generate_key_id(prefix: str) -> str:
        import uuid
        return f"{prefix}_{uuid.uuid4().hex[:12]}_{int(time.time())}"

    def get_statistics(self) -> dict:
        stats = {"total": 0, "active": 0, "expired": 0,
                 "revoked": 0, "destroyed": 0}
        for rec in self._key_index.values():
            stats["total"] += 1
            s = rec.status
            if s in stats:
                stats[s] += 1
        return stats
