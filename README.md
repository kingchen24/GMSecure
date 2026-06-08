<p align="center">
  <img src="screenshots/01-main-page.png" alt="GMSecure Banner" width="100%">
</p>

<h1 align="center">🔐 GMSecure — 国密安全文件交换平台</h1>

<p align="center">
  <strong>基于国密算法 (SM2/SM3/SM4) 的端到端安全文件交换系统</strong>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-blue.svg" alt="Python">
  <img src="https://img.shields.io/badge/Flask-2.3+-green.svg" alt="Flask">
  <img src="https://img.shields.io/badge/SM2-✓-orange.svg" alt="SM2">
  <img src="https://img.shields.io/badge/SM3-✓-red.svg" alt="SM3">
  <img src="https://img.shields.io/badge/SM4-✓-purple.svg" alt="SM4">
  <img src="https://img.shields.io/badge/Tests-29/29_Passed-brightgreen.svg" alt="Tests">
  <img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License">
</p>

---

## 📖 项目简介

**GMSecure** 是一个基于中国国家密码标准的**安全文件交换平台**，完整实现了 **SM2** (公钥密码)、**SM3** (哈希摘要) 和 **SM4** (对称加密) 三大国密算法，提供从身份认证、密钥协商、数据加密到完整性校验的全流程安全传输能力。

> 🎯 **适用场景**：政务办公 | 金融数据交换 | 医疗隐私传输 | 企业内部安全通信

---

## 🏗️ 系统架构

```
┌──────────────────────────────────────────────────────────┐
│                      Web 前端 (Flask 模板)                 │
│           安全传输 | 签名验签 | 加解密 | 密钥管理            │
├──────────────────────────────────────────────────────────┤
│                    Flask REST API 层                       │
│         /api/keys   /api/sign   /api/encrypt ...          │
├──────────┬──────────┬────────────┬───────────────────────┤
│   SM2    │   SM3    │    SM4     │   密钥生命周期管理       │
│ 签名/验签 │ 哈希摘要  │  文件加解密  │  生成→存储→轮换→销毁    │
│ 密钥协商  │ 完整性校验│  安全传输   │                       │
├──────────┴──────────┴────────────┴───────────────────────┤
│                    gmssl 国密算法库                        │
└──────────────────────────────────────────────────────────┘
```

---

## ✨ 核心功能

| 模块 | 算法 | 功能 |
|------|------|------|
| **SM2 密钥协商与数字签名** | SM2 (ECC-256) | 密钥对生成、数字签名/验签、ECDH密钥协商、挑战-应答身份认证 |
| **SM4 文件加解密** | SM4 (128-bit) | CBC/ECB模式加解密、PKCS#7填充、端到端安全文件传输 |
| **SM3 消息摘要与完整性校验** | SM3 (256-bit) | 数据/文件摘要、防篡改校验、HMAC-SM3消息认证码 |
| **密钥生命周期管理** | 融合 | 密钥生成→安全存储→分发→轮换→吊销→安全销毁(三次覆写) |

---

## 📸 界面展示

### 🏠 主页面 — 系统总览

<p align="center">
  <img src="screenshots/01-main-page.png" alt="主界面" width="90%">
</p>

系统主页展示国密算法安全文件交换平台的核心能力，包含 **安全特性面板** 和 **系统状态仪表盘**。

---

### 🔒 安全特性总览

<p align="center">
  <img src="screenshots/02-security-features.png" alt="安全特性" width="90%">
</p>

展示 SM2/SM3/SM4 三大国密算法的核心安全特性，包含密钥协商、数字签名、端到端加密、完整性校验等能力说明。

---

### 📁 安全文件传输

<p align="center">
  <img src="screenshots/03-transfer-panel.png" alt="安全传输" width="90%">
</p>

端到端安全文件传输面板：选择文件 → SM4加密 → SM2签名 → SM3完整性校验 → 安全传输，全流程可视化。

---

### ✍️ 签名与验签

<p align="center">
  <img src="screenshots/04-sign-panel.png" alt="签名验签" width="90%">
</p>

基于 **SM2** 的数字签名/验签功能面板：生成密钥对、对数据签名、验证签名有效性，支持身份认证场景。

---

### 🔐 文件加解密

<p align="center">
  <img src="screenshots/05-encrypt-panel.png" alt="加解密" width="90%">
</p>

基于 **SM4** 的文件加解密模块：支持 CBC/ECB 两种加密模式，PKCS#7 填充，提供独立的加密与解密操作。

---

### ✅ 完整性校验

<p align="center">
  <img src="screenshots/06-integrity-panel.png" alt="完整性校验" width="90%">
</p>

基于 **SM3** 的消息摘要与完整性校验面板：计算文件/数据摘要值，支持防篡改检测和 HMAC-SM3 消息认证码。

---

### 🔑 密钥生命周期管理

<p align="center">
  <img src="screenshots/07-key-panel.png" alt="密钥管理" width="90%">
</p>

密钥全生命周期管理面板：支持 SM2/SM4 密钥的**生成、存储、轮换、吊销与安全销毁**。

---

### 🧪 算法验证

<p align="center">
  <img src="screenshots/08-algo-panel.png" alt="算法验证" width="90%">
</p>

国密算法全流程验证面板：一键测试 SM2/SM3/SM4 算法功能，共 **29 项自动化测试全部通过**。

---

### 📊 API 测试结果

<p align="center">
  <img src="screenshots/10-api-tests.png" alt="API测试" width="70%">
</p>

RESTful API 在线测试结果 — JSON 格式展示各算法模块验证状态。

---

## 🚀 快速开始

### 环境要求

- Python **3.10+**
- pip

### 安装与运行

```bash
# 1. 克隆仓库
git clone https://github.com/your-username/GMSecure.git
cd GMSecure

# 2. 安装依赖
cd backend
pip install -r requirements.txt

# 3. 启动服务
python app.py

# 4. 访问平台
# 打开浏览器访问: http://localhost:5000
```

### 运行测试

```bash
cd tests
python test_crypto.py
```

预期输出：
```
============================================================
  国密算法安全文件交换平台 - 全流程验证测试
  SM2(签名/密钥协商) | SM3(摘要) | SM4(加密)
============================================================

[SM2] 签名与验签 ...................... ✅ PASS
[SM2] 密钥协商 ........................ ✅ PASS
[SM2] 身份认证流程 ..................... ✅ PASS
[SM3] 数据摘要 ......................... ✅ PASS
[SM3] 文件完整性校验 ................... ✅ PASS
[SM4] 加解密 ........................... ✅ PASS
[SM4] 端到端文件安全传输 ............... ✅ PASS
[密钥管理] 全生命周期 .................. ✅ PASS
...
🎉 全流程集成测试通过! (29/29)
```

---

## 📂 项目结构

```
GMSecure/
├── backend/                    # 后端核心
│   ├── app.py                  # Flask 主应用 (15个API路由)
│   ├── sm2_module.py           # SM2 密钥协商与数字签名
│   ├── sm3_module.py           # SM3 消息摘要与完整性校验
│   ├── sm4_module.py           # SM4 文件加解密
│   ├── key_manager.py          # 密钥生命周期管理
│   ├── file_handler.py         # 安全文件传输处理器
│   ├── requirements.txt        # Python 依赖
│   └── templates/
│       └── index.html          # 现代 Web 前端界面
├── tests/
│   └── test_crypto.py          # 29项自动化测试
├── screenshots/                # 界面截图
└── README.md
```

---

## 🔬 算法技术细节

### SM2 (公钥密码算法)
- **椭圆曲线**: SM2 P-256 (国密推荐曲线)
- **密钥长度**: 256-bit (64 hex chars)
- **签名算法**: SM2 Sign/Verify (基于SM3哈希)
- **密钥协商**: ECDH + SM3 KDF (四公钥排序一致性派生)

### SM3 (哈希摘要算法)
- **输出长度**: 256-bit (64 hex chars)
- **压缩函数**: Merkle-Damgård 结构
- **安全强度**: 128-bit (抗碰撞)
- **扩展**: HMAC-SM3 消息认证码

### SM4 (分组密码算法)
- **分组长度**: 128-bit
- **密钥长度**: 128-bit
- **工作模式**: ECB / CBC
- **填充方式**: PKCS#7
- **轮数**: 32 轮 Feistel 结构

---

## 📋 API 接口

| 方法 | 路由 | 功能 |
|------|------|------|
| `GET` | `/api/status` | 系统状态与算法检测 |
| `POST` | `/api/keys/generate` | 生成密钥(SM2/SM4) |
| `GET` | `/api/keys` | 查询密钥列表与统计 |
| `POST` | `/api/keys/<id>/rotate` | 密钥轮换 |
| `POST` | `/api/keys/<id>/revoke` | 密钥吊销 |
| `POST` | `/api/keys/<id>/destroy` | 密钥安全销毁 |
| `POST` | `/api/sign` | SM2 数字签名 |
| `POST` | `/api/verify` | SM2 签名验证 |
| `POST` | `/api/encrypt` | SM4 文件加密 |
| `POST` | `/api/decrypt` | SM4 文件解密 |
| `POST` | `/api/digest` | SM3 文件摘要 |
| `POST` | `/api/verify-integrity` | SM3 完整性校验 |
| `POST` | `/api/secure-transfer` | 端到端安全传输 |
| `GET` | `/api/test/all` | 全量算法验证测试 |

---

## 🛡️ 安全特性

- ✅ **SM2 端到端身份认证**: 基于挑战-应答机制
- ✅ **SM4 端到端加密**: 文件内容全程密文传输
- ✅ **SM3 完整性保护**: 防篡改、防重放
- ✅ **密钥安全存储**: 加密存储于密钥文件
- ✅ **密钥安全销毁**: 三次覆写(0xFF→0x00→随机)后删除
- ✅ **密钥自动轮换**: 支持定时轮换策略
- ✅ **PKCS#7 填充**: 符合密码学最佳实践

---

## 📝 License

本项目基于 **MIT License** 开源，欢迎 Star ⭐ 和 PR！

---

<p align="center">
  <sub>Built with ❤️ using gmssl | Flask | Playwright</sub>
</p>
