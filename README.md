# PassKey

基于 WebAuthn 的密钥管理后台，支持无密码注册和登录、多设备凭证管理，以及模拟 API Key 的创建、查看和重置。创建、查看明文和重置均需使用 Passkey 二次验证。

## 本地运行

1. 按[后端 README](passkey-backend/README.md)启动 MySQL 和后端，配置 API Key 加密密钥。
2. 按[前端 README](passkey-frontend/README.md)启动前端，打开 [http://localhost:5173](http://localhost:5173)。

后端集成测试见[测试说明](passkey-backend/README.md#后端测试)。

## 项目文档

- [作业需求](passkey-backend/docs/requirements.md)
- [AI 开发复盘](AI_REVIEW.md)
