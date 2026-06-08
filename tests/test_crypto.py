"""
国密算法全流程验证测试
测试 SM2/SM3/SM4 各模块功能
"""

import os
import sys
import json
import base64
import unittest
import tempfile
import hashlib

# 添加 backend 到路径
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'backend'))

from sm2_module import SM2Module, SM2KeyPair
from sm3_module import SM3Module
from sm4_module import SM4Module
from key_manager import KeyLifecycleManager, KeyType, KeyStatus
from file_handler import SecureFileHandler


class TestSM2Module(unittest.TestCase):
    """SM2 密钥协商与数字签名测试"""

    def setUp(self):
        self.sm2 = SM2Module()

    def test_generate_keypair(self):
        """测试密钥对生成"""
        keypair = self.sm2.generate_keypair()
        self.assertEqual(len(keypair.private_key_hex), 64)
        self.assertTrue(len(keypair.public_key_hex) >= 128)
        print(f"  [✓] SM2密钥对生成成功 - 私钥:{len(keypair.private_key_hex)}hex 公钥:{len(keypair.public_key_hex)}hex")

    def test_sign_and_verify(self):
        """测试签名与验签"""
        keypair = self.sm2.generate_keypair()
        test_data = b"SM2 Test Message - GuoMi Digital Signature"

        # 签名
        signature = self.sm2.sign(keypair.private_key_hex, test_data)
        self.assertTrue(len(signature) > 0)

        # 验签通过
        verified = self.sm2.verify(keypair.public_key_hex, test_data, signature)
        self.assertTrue(verified)

        # 篡改数据后验签失败
        tampered = b"SM2 Test Message - Tampered Data!"
        verified_tampered = self.sm2.verify(keypair.public_key_hex, tampered, signature)
        self.assertFalse(verified_tampered)

        print(f"  [✓] SM2签名/验签测试通过 - 签名长度:{len(signature)}字节")

    def test_sign_verify_base64(self):
        """测试Base64签名与验签"""
        keypair = self.sm2.generate_keypair()
        data = b"Base64 Test Data"

        sig_b64 = self.sm2.sign_base64(keypair.private_key_hex, data)
        verified = self.sm2.verify_base64(keypair.public_key_hex, data, sig_b64)
        self.assertTrue(verified)
        print(f"  [✓] SM2 Base64签名/验签测试通过")

    def test_key_exchange(self):
        """测试密钥协商"""
        # 双方各自生成密钥对
        alice_keypair = self.sm2.generate_keypair()
        bob_keypair = self.sm2.generate_keypair()

        # 双方各自生成临时密钥
        alice_eph_priv, alice_eph_pub, _ = self.sm2.key_exchange_init(
            alice_keypair.private_key_hex
        )
        bob_eph_priv, bob_eph_pub, _ = self.sm2.key_exchange_init(
            bob_keypair.private_key_hex
        )

        # 双方计算共享密钥
        alice_shared = self.sm2.key_exchange_compute(
            alice_keypair.private_key_hex, alice_eph_priv,
            bob_keypair.public_key_hex, bob_eph_pub,
            is_initiator=True
        )
        bob_shared = self.sm2.key_exchange_compute(
            bob_keypair.private_key_hex, bob_eph_priv,
            alice_keypair.public_key_hex, alice_eph_pub,
            is_initiator=False
        )

        self.assertEqual(alice_shared, bob_shared)
        self.assertEqual(len(alice_shared), 16)
        print(f"  [✓] SM2密钥协商测试通过 - 共享密钥:{alice_shared.hex()[:16]}...")

    def test_auth_challenge(self):
        """测试身份认证挑战-应答"""
        keypair = self.sm2.generate_keypair()
        challenge = self.sm2.generate_auth_challenge()

        # 被认证方签名挑战
        sig_b64 = self.sm2.sign_challenge(keypair.private_key_hex, challenge)

        # 认证方验证
        verified = self.sm2.verify_challenge(keypair.public_key_hex, challenge, sig_b64)
        self.assertTrue(verified)

        # 错误挑战验证失败
        wrong_challenge = os.urandom(32)
        verified_wrong = self.sm2.verify_challenge(keypair.public_key_hex, wrong_challenge, sig_b64)
        self.assertFalse(verified_wrong)

        print(f"  [✓] SM2身份认证挑战-应答测试通过")


class TestSM3Module(unittest.TestCase):
    """SM3 消息摘要与完整性校验测试"""

    def setUp(self):
        self.sm3 = SM3Module()

    def test_hash(self):
        """测试消息摘要"""
        data = b"SM3 Hash Test"
        digest = self.sm3.hash(data)
        self.assertEqual(len(digest), 32)
        print(f"  [✓] SM3摘要计算 - 长度:{len(digest)}字节 SHA256:{digest.hex()[:16]}...")

    def test_hash_consistency(self):
        """测试摘要一致性"""
        data = b"Consistency Test"
        d1 = self.sm3.hash(data)
        d2 = self.sm3.hash(data)
        self.assertEqual(d1, d2)
        print(f"  [✓] SM3摘要一致性通过")

    def test_hash_avalanche(self):
        """测试雪崩效应"""
        d1 = self.sm3.hash(b"test")
        d2 = self.sm3.hash(b"Test")
        # 两个不同输入应有完全不同的摘要
        self.assertNotEqual(d1, d2)
        diff_bits = sum(bin(a ^ b).count('1') for a, b in zip(d1, d2))
        print(f"  [✓] SM3雪崩效应 - 不同比特数:{diff_bits}/256")

    def test_integrity_verify(self):
        """测试完整性校验"""
        data = b"Integrity Test Data"
        digest = self.sm3.hash(data)

        # 正确验证
        self.assertTrue(self.sm3.verify_integrity(data, digest))

        # 篡改后验证失败
        tampered = b"Integrity Test Data Modified"
        self.assertFalse(self.sm3.verify_integrity(tampered, digest))

        print(f"  [✓] SM3完整性校验测试通过")

    def test_file_hash(self):
        """测试文件摘要"""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt') as f:
            f.write(b"SM3 File Hash Test Data" * 100)
            f.flush()

        try:
            digest = self.sm3.hash_file(f.name)
            self.assertEqual(len(digest), 32)

            # 验证文件完整性
            self.assertTrue(self.sm3.verify_file_integrity(f.name, digest))
            print(f"  [✓] SM3文件摘要测试通过")
        finally:
            os.unlink(f.name)

    def test_hmac_sm3(self):
        """测试 HMAC-SM3"""
        key = os.urandom(16)
        data = b"HMAC-SM3 Test"
        hmac_val = self.sm3.hmac_hash(key, data)
        self.assertEqual(len(hmac_val), 32)

        # 正确验证
        self.assertTrue(self.sm3.verify_hmac(key, data, hmac_val))

        # 错误密钥验证失败
        wrong_key = os.urandom(16)
        self.assertFalse(self.sm3.verify_hmac(wrong_key, data, hmac_val))

        print(f"  [✓] HMAC-SM3测试通过")


class TestSM4Module(unittest.TestCase):
    """SM4 文件加解密测试"""

    def setUp(self):
        self.sm4 = SM4Module()

    def test_generate_key(self):
        """测试密钥生成"""
        key = self.sm4.generate_key()
        self.assertEqual(len(key), 16)
        print(f"  [✓] SM4密钥生成 - {len(key)*8}位")

    def test_encrypt_decrypt_cbc(self):
        """测试CBC模式加解密"""
        key = self.sm4.generate_key()
        iv = self.sm4.generate_iv()
        plaintext = b"SM4 CBC Mode Encryption Test!" * 10

        ciphertext = self.sm4.encrypt_cbc(key, iv, plaintext)
        self.assertNotEqual(ciphertext, plaintext)

        decrypted = self.sm4.decrypt_cbc(key, iv, ciphertext)
        self.assertEqual(decrypted, plaintext)
        print(f"  [✓] SM4-CBC加解密测试通过")

    def test_encrypt_decrypt_ecb(self):
        """测试ECB模式加解密"""
        key = self.sm4.generate_key()
        plaintext = b"SM4 ECB Mode Test Data!" * 10

        ciphertext = self.sm4.encrypt_ecb(key, plaintext)
        decrypted = self.sm4.decrypt_ecb(key, ciphertext)
        self.assertEqual(decrypted, plaintext)
        print(f"  [✓] SM4-ECB加解密测试通过")

    def test_padding(self):
        """测试PKCS7填充"""
        # 测试各种长度数据
        for size in [1, 15, 16, 17, 31, 32, 100]:
            data = os.urandom(size)
            padded = self.sm4._pkcs7_pad(data)
            unpadded = self.sm4._pkcs7_unpad(padded)
            self.assertEqual(data, unpadded)
            self.assertEqual(len(padded) % 16, 0)
        print(f"  [✓] PKCS7填充测试通过")

    def test_derive_key_from_password(self):
        """测试密码派生密钥"""
        key, salt = self.sm4.derive_key_from_password("my_secure_password")
        self.assertEqual(len(key), 16)
        self.assertEqual(len(salt), 16)

        # 相同密码应派生相同密钥
        key2, _ = self.sm4.derive_key_from_password("my_secure_password", salt)
        self.assertEqual(key, key2)

        # 不同密码应派生不同密钥
        key3, _ = self.sm4.derive_key_from_password("different_password", salt)
        self.assertNotEqual(key, key3)

        print(f"  [✓] 密码派生密钥测试通过")

    def test_encrypt_decrypt_file(self):
        """测试文件加解密"""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt') as f:
            test_data = b"SM4 File Encryption Test Data\n" * 1000
            f.write(test_data)
            f.flush()
            input_path = f.name

        enc_path = input_path + '.enc'
        dec_path = input_path + '.dec'

        try:
            # 加密
            key, iv, integrity_b64 = self.sm4.encrypt_file(input_path, enc_path, mode="CBC")
            self.assertTrue(os.path.exists(enc_path))

            # 解密并验证
            result = self.sm4.decrypt_file(enc_path, dec_path, key, iv, "CBC", integrity_b64)
            self.assertTrue(result)

            # 验证解密内容
            with open(dec_path, 'rb') as f:
                decrypted = f.read()
            self.assertEqual(decrypted, test_data)

            print(f"  [✓] SM4文件加解密测试通过 - 原始:{len(test_data)}B")
        finally:
            for p in [input_path, enc_path, dec_path]:
                if os.path.exists(p):
                    os.unlink(p)

    def test_encrypt_with_metadata(self):
        """测试带元数据的加解密"""
        with tempfile.NamedTemporaryFile(delete=False, suffix='.txt') as f:
            test_data = b"SM4 Metadata Encryption Test" * 100
            f.write(test_data)
            f.flush()
            input_path = f.name

        enc_path = input_path + '.enc'
        output_dir = os.path.dirname(input_path)

        try:
            metadata = self.sm4.encrypt_file_with_metadata(input_path, enc_path)
            self.assertIn('key_b64', metadata)
            self.assertIn('iv_b64', metadata)
            self.assertIn('integrity_b64', metadata)

            dec_path = self.sm4.decrypt_file_with_metadata(enc_path, output_dir, metadata)
            with open(dec_path, 'rb') as f:
                decrypted = f.read()
            self.assertEqual(decrypted, test_data)
            print(f"  [✓] SM4元数据加密传输测试通过")
        finally:
            for p in [input_path, enc_path]:
                if os.path.exists(p):
                    os.unlink(p)
            # 清理解密文件
            for fn in os.listdir(output_dir):
                if fn.startswith(os.path.basename(input_path)):
                    os.unlink(os.path.join(output_dir, fn))


class TestKeyLifecycle(unittest.TestCase):
    """密钥生命周期管理测试"""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.key_mgr = KeyLifecycleManager(self.temp_dir, "test_password")

    def tearDown(self):
        # 清理
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    def test_generate_sm2_keypair(self):
        """测试生成SM2密钥对"""
        record = self.key_mgr.generate_sm2_keypair(label="测试签名密钥")
        self.assertEqual(record.status, KeyStatus.ACTIVE.value)
        self.assertEqual(record.key_type, KeyType.SM2_SIGN.value)
        self.assertTrue(len(record.key_id) > 0)

        # 获取密钥
        keypair = self.key_mgr.get_sm2_keypair(record.key_id)
        self.assertIsNotNone(keypair)
        self.assertEqual(len(keypair.private_key_hex), 64)
        print(f"  [✓] SM2密钥生成与存储测试通过")

    def test_generate_sm4_key(self):
        """测试生成SM4密钥"""
        record = self.key_mgr.generate_sm4_key(label="测试会话密钥", validity_hours=1)
        self.assertEqual(record.status, KeyStatus.ACTIVE.value)

        key = self.key_mgr.get_sm4_key(record.key_id)
        self.assertIsNotNone(key)
        self.assertEqual(len(key), 16)
        print(f"  [✓] SM4密钥生成与存储测试通过")

    def test_key_revocation(self):
        """测试密钥吊销"""
        record = self.key_mgr.generate_sm2_keypair()
        success = self.key_mgr.revoke_key(record.key_id, "测试吊销")
        self.assertTrue(success)

        revoked = self.key_mgr.get_key_record(record.key_id)
        self.assertEqual(revoked.status, KeyStatus.REVOKED.value)

        # 吊销后密钥不可获取
        keypair = self.key_mgr.get_sm2_keypair(record.key_id)
        self.assertIsNone(keypair)
        print(f"  [✓] 密钥吊销测试通过")

    def test_key_destruction(self):
        """测试密钥销毁"""
        record = self.key_mgr.generate_sm4_key()
        key_id = record.key_id

        success = self.key_mgr.destroy_key(key_id)
        self.assertTrue(success)

        destroyed = self.key_mgr.get_key_record(key_id)
        self.assertEqual(destroyed.status, KeyStatus.DESTROYED.value)
        self.assertEqual(destroyed.key_data, "")

        # 密钥文件应被删除
        key_path = os.path.join(self.temp_dir, f"{key_id}.key")
        self.assertFalse(os.path.exists(key_path))
        print(f"  [✓] 密钥安全销毁测试通过")

    def test_key_rotation(self):
        """测试密钥轮换"""
        old_record = self.key_mgr.generate_sm4_key(label="轮换测试密钥")
        old_id = old_record.key_id

        new_record = self.key_mgr.rotate_key(old_id)
        self.assertIsNotNone(new_record)
        self.assertNotEqual(new_record.key_id, old_id)
        self.assertEqual(new_record.status, KeyStatus.ACTIVE.value)

        # 旧密钥应被吊销
        old = self.key_mgr.get_key_record(old_id)
        self.assertEqual(old.status, KeyStatus.REVOKED.value)
        print(f"  [✓] 密钥轮换测试通过")

    def test_key_export_import(self):
        """测试密钥导出/导入"""
        record = self.key_mgr.generate_sm2_keypair(label="备份测试密钥")

        # 导出
        backup = self.key_mgr.export_key_backup(record.key_id, "backup_password")
        self.assertIsNotNone(backup)

        # 导入
        imported = self.key_mgr.import_key_backup(backup, "backup_password")
        self.assertIsNotNone(imported)
        self.assertEqual(imported.status, KeyStatus.ACTIVE.value)
        print(f"  [✓] 密钥备份/恢复测试通过")

    def test_get_statistics(self):
        """测试统计信息"""
        self.key_mgr.generate_sm2_keypair()
        self.key_mgr.generate_sm4_key()
        stats = self.key_mgr.get_statistics()
        self.assertEqual(stats["active"], 2)
        self.assertEqual(stats["total"], 2)
        print(f"  [✓] 密钥统计测试通过 - {stats}")


class TestSecureFileHandler(unittest.TestCase):
    """文件安全传输处理器测试"""

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        keys_dir = os.path.join(self.temp_dir, 'keys')
        uploads_dir = os.path.join(self.temp_dir, 'uploads')
        enc_dir = os.path.join(self.temp_dir, 'encrypted')

        self.key_mgr = KeyLifecycleManager(keys_dir, "handler_test")
        self.handler = SecureFileHandler(self.key_mgr, uploads_dir, enc_dir)

        # 预生成密钥
        self.sm2_record = self.key_mgr.generate_sm2_keypair(label="处理器签名密钥")
        self.sm4_record = self.key_mgr.generate_sm4_key(label="处理器加密密钥")

        # 创建测试文件
        self.test_file = os.path.join(uploads_dir, 'test.txt')
        with open(self.test_file, 'w') as f:
            f.write("Secure File Handler Integration Test Data\n" * 500)

    def tearDown(self):
        import shutil
        if os.path.exists(self.temp_dir):
            shutil.rmtree(self.temp_dir)

    def test_sign_and_verify_file(self):
        """测试文件签名与验签"""
        sign_info = self.handler.sign_file(self.test_file, self.sm2_record.key_id)
        self.assertIn('signature_b64', sign_info)
        self.assertIn('digest_b64', sign_info)

        # 验证签名
        ver_result = self.handler.verify_signature(self.test_file, sign_info)
        self.assertTrue(ver_result['valid'])
        self.assertTrue(ver_result['digest_match'])
        self.assertTrue(ver_result['signature_valid'])
        print(f"  [✓] 文件签名验签集成测试通过")

    def test_encrypt_decrypt_transfer(self):
        """测试端到端加密传输"""
        # 加密
        transfer_pkg = self.handler.encrypt_file_for_transfer(
            self.test_file,
            self.sm4_record.key_id,
            signer_sm2_key_id=self.sm2_record.key_id
        )
        self.assertIn('encrypted_file', transfer_pkg)
        self.assertIn('signature', transfer_pkg)

        # 解密验证
        output_dir = os.path.join(self.temp_dir, 'decrypted')
        os.makedirs(output_dir, exist_ok=True)
        result = self.handler.decrypt_transferred_file(
            transfer_pkg['encrypted_file'],
            transfer_pkg,
            output_dir
        )
        self.assertTrue(result['all_ok'])
        self.assertTrue(result['integrity_ok'])
        self.assertTrue(result['signature_ok'])
        print(f"  [✓] 端到端安全传输集成测试通过")

    def test_checksum(self):
        """测试校验和"""
        result = self.handler.compute_file_checksum(self.test_file)
        self.assertIn('digest_b64', result)
        self.assertIn('digest_hex', result)

        # 校验
        match = self.handler.verify_file_checksum(self.test_file, result['digest_b64'])
        self.assertTrue(match)
        print(f"  [✓] SM3文件校验和测试通过")


class TestIntegration(unittest.TestCase):
    """全流程集成测试"""

    def setUp(self):
        self.sm2 = SM2Module()
        self.sm3 = SM3Module()
        self.sm4 = SM4Module()

    def test_full_pipeline(self):
        """全流程: SM2签名 + SM4加密 + SM3完整性校验"""
        print("\n  === 国密算法全流程集成测试 ===")

        # 1. 生成SM2密钥对(用于签名/身份认证)
        keypair = self.sm2.generate_keypair()
        print(f"  [1/6] SM2密钥对生成 ✓")

        # 2. 生成SM4会话密钥
        sm4_key = self.sm4.generate_key()
        sm4_iv = self.sm4.generate_iv()
        print(f"  [2/6] SM4会话密钥生成 ✓")

        # 3. 原始数据
        original_data = b"GuoMi Full Pipeline Test - SM2/SM3/SM4 Integration 2024" * 50

        # 4. SM3计算摘要
        digest = self.sm3.hash(original_data)
        print(f"  [3/6] SM3摘要计算 ✓ - {digest.hex()[:32]}...")

        # 5. SM2签名
        signature = self.sm2.sign(keypair.private_key_hex, digest)
        print(f"  [4/6] SM2数字签名 ✓ - 签名长度:{len(signature)}B")

        # 6. SM4加密
        ciphertext = self.sm4.encrypt_cbc(sm4_key, sm4_iv, original_data)
        print(f"  [5/6] SM4数据加密 ✓ - 密文长度:{len(ciphertext)}B")

        # 7. 传输...(模拟)
        # 在接收方:

        # 8. SM4解密
        decrypted = self.sm4.decrypt_cbc(sm4_key, sm4_iv, ciphertext)
        self.assertEqual(decrypted, original_data)
        print(f"  [6/6] SM4解密 + 数据一致性验证 ✓")

        # 9. SM3完整性校验
        decrypted_digest = self.sm3.hash(decrypted)
        self.assertEqual(decrypted_digest, digest)
        print(f"  [✓] SM3完整性校验通过 ✓")

        # 10. SM2验签
        verified = self.sm2.verify(keypair.public_key_hex, decrypted_digest, signature)
        self.assertTrue(verified)
        print(f"  [✓] SM2签名验证通过 ✓")

        print("  === 全流程集成测试全部通过! 🎉 ===")
        self.assertTrue(True)


def print_banner():
    print("=" * 60)
    print("  国密算法安全文件交换平台 - 全流程验证测试")
    print("  SM2(签名/密钥协商) | SM3(摘要) | SM4(加密)")
    print("=" * 60)


if __name__ == '__main__':
    print_banner()
    # 创建测试套件
    loader = unittest.TestLoader()
    suite = unittest.TestSuite()

    print(">>> SM2 密钥协商与数字签名测试")
    suite.addTests(loader.loadTestsFromTestCase(TestSM2Module))

    print("\n>>> SM3 消息摘要与完整性校验测试")
    suite.addTests(loader.loadTestsFromTestCase(TestSM3Module))

    print("\n>>> SM4 文件加解密测试")
    suite.addTests(loader.loadTestsFromTestCase(TestSM4Module))

    print("\n>>> 密钥生命周期管理测试")
    suite.addTests(loader.loadTestsFromTestCase(TestKeyLifecycle))

    print("\n>>> 文件安全传输处理器测试")
    suite.addTests(loader.loadTestsFromTestCase(TestSecureFileHandler))

    print("\n>>> 全流程集成测试")
    suite.addTests(loader.loadTestsFromTestCase(TestIntegration))

    print("\n" + "=" * 60)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)

    # 输出总结
    print("\n" + "=" * 60)
    print(f"测试总数: {result.testsRun}")
    print(f"成功: {result.testsRun - len(result.failures) - len(result.errors)}")
    print(f"失败: {len(result.failures)}")
    print(f"错误: {len(result.errors)}")

    if result.wasSuccessful():
        print("\n🎉 国密算法全流程验证全部通过!")
    else:
        print("\n❌ 部分测试失败,请检查")

    sys.exit(0 if result.wasSuccessful() else 1)
