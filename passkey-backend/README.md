# PassKey 后端

基于 Spring Security 和 WebAuthn，支持 Passkey 登录、多设备凭证管理和模拟 API Key 管理。

## 本地启动

环境要求为 Java 21 和 Docker Compose。首次使用 API Key 功能前，用 `openssl rand -base64 32` 生成加密密钥，保存到仓库根目录下的 `config/application-dev.yaml`。后续启动复用同一密钥。

```yaml
api-key:
  encryption-key: "<Base64 密钥>"
```

在仓库根目录运行以下命令。

```sh
docker compose up -d --wait
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
```

后端监听 `localhost:8080`，默认 WebAuthn 来源为 `http://localhost:5173`。

- 使用已有 MySQL 时，通过 `DB_URL`、`DB_USER`、`DB_PASSWORD` 配置连接，并在目标库执行 [schema.sql](src/main/resources/schema.sql)。
- 也可通过 `API_KEY_ENCRYPTION_KEY` 注入加密密钥。前端地址变化时，按需配置 `PASSKEY_ORIGIN` 和 `PASSKEY_RP_ID`。

## 后端测试

集成测试使用独立的 MySQL（`127.0.0.1:33306`）和测试代码生成的 Passkey 凭证。

```sh
docker compose -f compose.test.yaml up -d --wait
./mvnw test
docker compose -f compose.test.yaml down
```

## 接口

登录态使用 HTTP Session。`POST` 和 `DELETE` 请求需将 `XSRF-TOKEN` Cookie 的值放入 `X-XSRF-TOKEN` 请求头。

### 注册与登录

| 接口 | 用途 |
| --- | --- |
| `POST /api/register/options` | 提交用户名，获取首把 Passkey 的注册参数 |
| `POST /api/register/finish` | 校验凭证并保存账号和首把 Passkey |
| `GET /api/me` | 查询会话中已登录的用户 |
| `POST /webauthn/authenticate/options` | Spring Security 生成登录参数 |
| `POST /login/webauthn` | Spring Security 验证 Passkey 并建立会话 |
| `POST /logout` | Spring Security 注销会话 |

### 凭证管理

管理接口要求登录，仅操作当前账号的凭证。每个账号至少保留一把 Passkey。

已有账号需通过以下接口完成二次验证后才能绑定新凭证。Spring Security 默认的 `/webauthn/register` 及其子路径返回 `403`。

| 接口 | 用途 |
| --- | --- |
| `GET /api/passkeys` | 列出当前账号的 Passkey |
| `POST /api/passkeys/step-up/bind` | 获取新增凭证所需的二次验证参数 |
| `POST /api/passkeys/options` | 提交已有凭证的二次验证断言，获取绑定新凭证的 WebAuthn 参数 |
| `POST /api/passkeys/verify` | 校验并绑定新凭证 |
| `POST /api/passkeys/{id}/step-up` | 获取指定凭证的解绑验证参数，只允许用准备保留的另一把凭证验证 |
| `DELETE /api/passkeys/{id}` | 提交二次验证断言并解绑指定凭证 |

### API Key 管理

每个账号可创建一把模拟 API Key，明文使用 AES-GCM 加密存储。

| 接口 | 用途 |
| --- | --- |
| `GET /api/api-key` | 返回 `maskedKey` 和 `updatedAt`，尚未创建时两者均为 `null` |
| `POST /api/api-key` | 提交创建操作的二次验证断言，创建密钥并返回 `key`、`maskedKey` 和 `updatedAt`，响应禁止缓存。通过验证后发现密钥已存在时返回 `409` |
| `POST /api/api-key/step-up/options` | 提交 `action`，可选 `create`、`reveal` 或 `reset`，获取本次二次验证参数 |
| `POST /api/api-key/reveal` | 提交二次验证断言，返回明文 `key`，响应禁止缓存 |
| `POST /api/api-key/reset` | 提交二次验证断言，替换旧 Key，返回新的 `maskedKey` 和 `updatedAt` |

二次验证接口返回 `challengeId` 和 `publicKey`。客户端通过 WebAuthn 取得 `assertion`，再随 `challengeId` 提交到对应接口。每个 Session 保留最新的 Challenge，限当前操作使用，五分钟内有效且只能提交一次。重置会让旧密钥对应的 Challenge 失效。验证失败返回 `403`，需重新获取参数。
