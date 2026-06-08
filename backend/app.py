"""
安全文件交换平台 - Flask 后端服务
基于国密算法(SM2/SM3/SM4)的端到端安全文件传输
"""

import os
import json
import base64
from datetime import datetime
from flask import Flask, request, jsonify, send_file, render_template
from flask_cors import CORS
from werkzeug.utils import secure_filename

from sm2_module import SM2Module
from sm3_module import SM3Module
from sm4_module import SM4Module
from key_manager import KeyLifecycleManager, KeyType
from file_handler import SecureFileHandler

# ==================== 应用初始化 ====================

app = Flask(__name__)
CORS(app)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")
ENCRYPTED_DIR = os.path.join(BASE_DIR, "encrypted_files")
KEYS_DIR = os.path.join(BASE_DIR, "keys")
DECRYPTED_DIR = os.path.join(BASE_DIR, "decrypted")

os.makedirs(DECRYPTED_DIR, exist_ok=True)

app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB

# 初始化各模块
sm2_mod = SM2Module()
sm3_mod = SM3Module()
sm4_mod = SM4Module()
key_mgr = KeyLifecycleManager(KEYS_DIR, master_password="secure_file_exchange_2024")
file_handler = SecureFileHandler(key_mgr, UPLOAD_DIR, ENCRYPTED_DIR)


def init_system():
    """系统初始化: 确保存在默认密钥对"""
    keys = key_mgr.get_active_keys(KeyType.SM2_SIGN.value)
    if not keys:
        print("[System] 初始化默认SM2签名密钥对...")
        key_mgr.generate_sm2_keypair(label="系统默认签名密钥", validity_days=365 * 5)
    keys = key_mgr.get_active_keys(KeyType.SM2_KEYEXCH.value)
    if not keys:
        print("[System] 初始化默认SM2密钥协商密钥对...")
        key_mgr.generate_sm2_keypair(label="系统默认密钥协商密钥",
                                     validity_days=365 * 5,
                                     key_type=KeyType.SM2_KEYEXCH.value)
    print("[System] 系统初始化完成")


# ==================== 页面路由 ====================

@app.route('/')
def index():
    """主页面"""
    return render_template('index.html')


# ==================== 密钥管理API ====================

@app.route('/api/keys', methods=['GET'])
def list_keys():
    """获取所有密钥列表"""
    try:
        keys = key_mgr.list_all_keys()
        result = []
        for k in keys:
            result.append({
                "key_id": k.key_id,
                "key_type": k.key_type,
                "status": k.status,
                "created_at": k.created_at,
                "expires_at": k.expires_at,
                "version": k.version,
                "label": k.label
            })
        return jsonify({"success": True, "keys": result, "stats": key_mgr.get_statistics()})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/keys/generate', methods=['POST'])
def generate_key():
    """生成新密钥"""
    try:
        data = request.get_json() or {}
        key_type = data.get('key_type', 'sm2_sign')
        label = data.get('label', '')
        validity = data.get('validity', 365)

        if key_type.startswith('sm2'):
            record = key_mgr.generate_sm2_keypair(
                label=label,
                validity_days=validity,
                key_type=key_type
            )
            keypair = key_mgr.get_sm2_keypair(record.key_id)
            return jsonify({
                "success": True,
                "key": {
                    "key_id": record.key_id,
                    "key_type": record.key_type,
                    "status": record.status,
                    "public_key_hex": keypair.public_key_hex,
                    "created_at": record.created_at,
                    "expires_at": record.expires_at,
                    "label": record.label
                }
            })
        elif key_type.startswith('sm4'):
            record = key_mgr.generate_sm4_key(
                label=label,
                validity_hours=data.get('validity_hours', 24),
                key_type=key_type
            )
            return jsonify({
                "success": True,
                "key": {
                    "key_id": record.key_id,
                    "key_type": record.key_type,
                    "status": record.status,
                    "created_at": record.created_at,
                    "expires_at": record.expires_at,
                    "label": record.label
                }
            })
        else:
            return jsonify({"success": False, "error": f"不支持的密钥类型: {key_type}"}), 400
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/keys/<key_id>', methods=['DELETE'])
def delete_key(key_id):
    """销毁密钥"""
    try:
        success = key_mgr.destroy_key(key_id)
        return jsonify({"success": success})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/keys/<key_id>/revoke', methods=['POST'])
def revoke_key(key_id):
    """吊销密钥"""
    try:
        data = request.get_json() or {}
        reason = data.get('reason', '')
        success = key_mgr.revoke_key(key_id, reason)
        return jsonify({"success": success})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/keys/<key_id>/rotate', methods=['POST'])
def rotate_key(key_id):
    """密钥轮换"""
    try:
        new_record = key_mgr.rotate_key(key_id)
        if new_record is None:
            return jsonify({"success": False, "error": "密钥轮换失败"}), 400
        result = {
            "key_id": new_record.key_id,
            "key_type": new_record.key_type,
            "status": new_record.status,
            "created_at": new_record.created_at,
            "expires_at": new_record.expires_at,
            "label": new_record.label
        }
        if new_record.key_type.startswith("sm2"):
            keypair = key_mgr.get_sm2_keypair(new_record.key_id)
            result["public_key_hex"] = keypair.public_key_hex
        return jsonify({"success": True, "new_key": result})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/keys/<key_id>/export', methods=['GET'])
def export_public_key(key_id):
    """导出公钥"""
    try:
        pub_key = key_mgr.export_public_key(key_id)
        if pub_key is None:
            return jsonify({"success": False, "error": "密钥不存在或非SM2密钥"}), 404
        return jsonify({"success": True, "public_key_hex": pub_key, "key_id": key_id})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ==================== 文件签名/验签API ====================

@app.route('/api/sign', methods=['POST'])
def sign_file():
    """文件签名"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传文件"}), 400

        file = request.files['file']
        key_id = request.form.get('key_id', '')

        if not key_id:
            return jsonify({"success": False, "error": "未指定签名密钥"}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_DIR, f"sign_{int(datetime.now().timestamp())}_{filename}")
        file.save(filepath)

        result = file_handler.sign_file(filepath, key_id)
        return jsonify({"success": True, "signature": result})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/verify', methods=['POST'])
def verify_file():
    """文件验签"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传文件"}), 400

        file = request.files['file']
        sign_info_json = request.form.get('sign_info', '{}')

        try:
            sign_info = json.loads(sign_info_json)
        except json.JSONDecodeError:
            return jsonify({"success": False, "error": "签名信息格式错误"}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_DIR, f"verify_{int(datetime.now().timestamp())}_{filename}")
        file.save(filepath)

        result = file_handler.verify_signature(filepath, sign_info)
        return jsonify({"success": True, "verification": result})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ==================== 文件加密/解密API ====================

@app.route('/api/encrypt', methods=['POST'])
def encrypt_file():
    """加密文件"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传文件"}), 400

        file = request.files['file']
        sm4_key_id = request.form.get('sm4_key_id', '')
        sign_key_id = request.form.get('sign_key_id', '')

        if not sm4_key_id:
            return jsonify({"success": False, "error": "未指定SM4加密密钥"}), 400

        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_DIR, f"raw_{int(datetime.now().timestamp())}_{filename}")
        file.save(filepath)

        result = file_handler.encrypt_file_for_transfer(
            filepath, sm4_key_id,
            signer_sm2_key_id=sign_key_id if sign_key_id else None
        )

        return jsonify({
            "success": True,
            "transfer_package": result,
            "message": "文件加密完成"
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/decrypt', methods=['POST'])
def decrypt_file():
    """解密文件"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传加密文件"}), 400

        file = request.files['file']
        transfer_package_json = request.form.get('transfer_package', '{}')

        try:
            transfer_package = json.loads(transfer_package_json)
        except json.JSONDecodeError:
            return jsonify({"success": False, "error": "传输包格式错误"}), 400

        filename = secure_filename(file.filename)
        enc_path = os.path.join(ENCRYPTED_DIR, f"dec_{int(datetime.now().timestamp())}_{filename}")
        file.save(enc_path)

        result = file_handler.decrypt_transferred_file(
            enc_path, transfer_package, DECRYPTED_DIR
        )

        download_name = transfer_package.get("original_filename", "decrypted_file")
        return send_file(
            result["output_path"],
            as_attachment=True,
            download_name=download_name,
            mimetype='application/octet-stream'
        )

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ==================== 完整性校验API ====================

@app.route('/api/checksum', methods=['POST'])
def compute_checksum():
    """计算文件校验和"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传文件"}), 400

        file = request.files['file']
        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_DIR, f"chk_{int(datetime.now().timestamp())}_{filename}")
        file.save(filepath)

        result = file_handler.compute_file_checksum(filepath)
        return jsonify({"success": True, "checksum": result})

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/verify-checksum', methods=['POST'])
def verify_checksum():
    """验证文件校验和"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传文件"}), 400

        file = request.files['file']
        expected_digest = request.form.get('expected_digest_b64', '')

        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_DIR, f"vchk_{int(datetime.now().timestamp())}_{filename}")
        file.save(filepath)

        match = file_handler.verify_file_checksum(filepath, expected_digest)
        computed = sm3_mod.hash_file_base64(filepath)

        return jsonify({
            "success": True,
            "match": match,
            "expected_digest_b64": expected_digest,
            "computed_digest_b64": computed
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ==================== 端到端传输API ====================

@app.route('/api/transfer/send', methods=['POST'])
def transfer_send():
    """发送方: 加密并签名文件"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传文件"}), 400

        file = request.files['file']
        sm4_key_id = request.form.get('sm4_key_id', '')
        sign_key_id = request.form.get('sign_key_id', '')

        if not sm4_key_id:
            # 自动生成临时SM4会话密钥
            sm4_record = key_mgr.generate_sm4_key(
                label="自动会话密钥", validity_hours=1
            )
            sm4_key_id = sm4_record.key_id

        filename = secure_filename(file.filename)
        filepath = os.path.join(UPLOAD_DIR, f"send_{int(datetime.now().timestamp())}_{filename}")
        file.save(filepath)

        result = file_handler.encrypt_file_for_transfer(
            filepath, sm4_key_id,
            signer_sm2_key_id=sign_key_id if sign_key_id else None
        )

        return jsonify({
            "success": True,
            "transfer_package": result,
            "message": "文件已加密，可用于安全传输"
        })

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/transfer/receive', methods=['POST'])
def transfer_receive():
    """接收方: 解密并验证文件"""
    try:
        if 'file' not in request.files:
            return jsonify({"success": False, "error": "未上传加密文件"}), 400

        file = request.files['file']
        transfer_package_json = request.form.get('transfer_package', '{}')

        try:
            transfer_package = json.loads(transfer_package_json)
        except json.JSONDecodeError:
            return jsonify({"success": False, "error": "传输包格式错误"}), 400

        filename = secure_filename(file.filename)
        enc_path = os.path.join(ENCRYPTED_DIR, f"recv_{int(datetime.now().timestamp())}_{filename}")
        file.save(enc_path)

        result = file_handler.decrypt_transferred_file(
            enc_path, transfer_package, DECRYPTED_DIR
        )

        if result["all_ok"]:
            return send_file(
                result["output_path"],
                as_attachment=True,
                download_name=transfer_package.get("original_filename", "decrypted_file"),
                mimetype='application/octet-stream'
            )
        else:
            return jsonify({
                "success": False,
                "verification": result,
                "error": "文件验证失败，已拒绝下载"
            }), 400

    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


# ==================== 系统状态API ====================

@app.route('/api/status', methods=['GET'])
def system_status():
    """系统状态"""
    key_mgr.check_and_expire_keys()
    return jsonify({
        "success": True,
        "status": "running",
        "sm2_available": True,
        "sm3_available": True,
        "sm4_available": True,
        "key_stats": key_mgr.get_statistics(),
        "algorithms": {
            "sm2": "密钥协商/数字签名 (256位)",
            "sm3": "消息摘要 (256位)",
            "sm4": "对称加密 (128位)"
        }
    })


# ==================== 算法测试API ====================

@app.route('/api/test/sm2', methods=['GET'])
def test_sm2():
    """SM2 算法测试"""
    try:
        keypair = sm2_mod.generate_keypair()
        test_data = b"SM2 Test Data - GuoMi Algorithm"
        signature = sm2_mod.sign_base64(keypair.private_key_hex, test_data)
        verified = sm2_mod.verify_base64(keypair.public_key_hex, test_data, signature)
        return jsonify({
            "success": True,
            "algorithm": "SM2",
            "test": "签名/验签",
            "key_pair_generated": True,
            "private_key_len": len(keypair.private_key_hex),
            "public_key_len": len(keypair.public_key_hex),
            "signature_b64": signature[:32] + "...",
            "verified": verified,
            "result": "SM2算法测试通过" if verified else "SM2算法测试失败"
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/test/sm3', methods=['GET'])
def test_sm3():
    """SM3 算法测试"""
    try:
        test_data = b"SM3 Test Data - GuoMi Algorithm"
        digest = sm3_mod.hash_hex(test_data)
        integrity = sm3_mod.verify_integrity_hex(test_data, digest)
        return jsonify({
            "success": True,
            "algorithm": "SM3",
            "test": "消息摘要/完整性校验",
            "digest_hex": digest,
            "digest_len": len(digest),
            "integrity_verified": integrity,
            "result": "SM3算法测试通过" if integrity else "SM3算法测试失败"
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/test/sm4', methods=['GET'])
def test_sm4():
    """SM4 算法测试"""
    try:
        test_data = b"SM4 Test Data - GuoMi Algorithm File Encryption Test!"
        key = sm4_mod.generate_key()
        iv = sm4_mod.generate_iv()

        # CBC 模式
        cipher = sm4_mod.encrypt_cbc(key, iv, test_data)
        plain = sm4_mod.decrypt_cbc(key, iv, cipher)
        cbc_ok = (plain == test_data)

        # ECB 模式
        cipher_ecb = sm4_mod.encrypt_ecb(key, test_data)
        plain_ecb = sm4_mod.decrypt_ecb(key, cipher_ecb)
        ecb_ok = (plain_ecb == test_data)

        return jsonify({
            "success": True,
            "algorithm": "SM4",
            "test": "加解密(CBC/ECB)",
            "key_len": len(key) * 8,
            "cbc_mode": "通过" if cbc_ok else "失败",
            "ecb_mode": "通过" if ecb_ok else "失败",
            "result": "SM4算法测试通过" if (cbc_ok and ecb_ok) else "SM4算法测试失败"
        })
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/test/all', methods=['GET'])
def test_all():
    """全流程算法验证"""
    results = {
        "sm2": None,
        "sm3": None,
        "sm4": None,
        "integration": None
    }

    try:
        # SM2 测试
        keypair = sm2_mod.generate_keypair()
        sig = sm2_mod.sign_base64(keypair.private_key_hex, b"Integration Test")
        results["sm2"] = sm2_mod.verify_base64(keypair.public_key_hex, b"Integration Test", sig)
    except Exception as e:
        results["sm2"] = str(e)

    try:
        # SM3 测试
        digest = sm3_mod.hash_hex(b"Integration Test")
        results["sm3"] = sm3_mod.verify_integrity_hex(b"Integration Test", digest)
    except Exception as e:
        results["sm3"] = str(e)

    try:
        # SM4 测试
        key = sm4_mod.generate_key()
        iv = sm4_mod.generate_iv()
        cipher = sm4_mod.encrypt_cbc(key, iv, b"Integration Test")
        plain = sm4_mod.decrypt_cbc(key, iv, cipher)
        results["sm4"] = (plain == b"Integration Test")
    except Exception as e:
        results["sm4"] = str(e)

    try:
        # 综合测试: SM2签名 + SM4加密 + SM3完整性
        keypair2 = sm2_mod.generate_keypair()
        test_msg = b"Full Integration - SM2/SM3/SM4"
        sm4_key = sm4_mod.generate_key()
        sm4_iv = sm4_mod.generate_iv()
        encrypted = sm4_mod.encrypt_cbc(sm4_key, sm4_iv, test_msg)
        file_hash = sm3_mod.hash_hex(test_msg)
        signature = sm2_mod.sign_base64(keypair2.private_key_hex, bytes.fromhex(file_hash))
        decrypted = sm4_mod.decrypt_cbc(sm4_key, sm4_iv, encrypted)
        decrypted_hash = sm3_mod.hash_hex(decrypted)
        sig_verified = sm2_mod.verify_base64(
            keypair2.public_key_hex, bytes.fromhex(decrypted_hash), signature
        )
        results["integration"] = (
            decrypted == test_msg and
            decrypted_hash == file_hash and
            sig_verified
        )
    except Exception as e:
        results["integration"] = str(e)

    all_pass = all(isinstance(v, bool) and v for v in results.values())

    return jsonify({
        "success": True,
        "all_pass": all_pass,
        "results": {
            "SM2_签名验签": "通过" if results["sm2"] is True else f"失败({results['sm2']})",
            "SM3_摘要完整性": "通过" if results["sm3"] is True else f"失败({results['sm3']})",
            "SM4_加解密": "通过" if results["sm4"] is True else f"失败({results['sm4']})",
            "综合集成测试": "通过" if results["integration"] is True else f"失败({results['integration']})"
        },
        "message": "国密算法全流程验证通过" if all_pass else "部分验证失败"
    })


# ==================== 启动入口 ====================

if __name__ == '__main__':
    init_system()
    print("=" * 60)
    print("  基于国密算法的安全文件交换平台")
    print("  算法: SM2(签名/密钥协商) | SM3(摘要) | SM4(加密)")
    print("=" * 60)
    app.run(host='0.0.0.0', port=5000, debug=True)
