# AGENTS.md

## 项目概述

本项目是基于 Passkey 的极简密钥管理后端，支持无密码注册与登录、多设备凭证管理，以及模拟生产 API Key 的脱敏展示、明文查看和重置。完整需求见 [需求文档](docs/requirements.md)。

## 1. 开发规范

1. **方案变更与收尾**
- 用户否定、修改或替换方案后，以最终确认的行为为准。用户指出的问题属于本次纠正，只有明确要求长期遵守的规则才写入开发规范或需求文档。
- 清理仅为旧方案服务的代码、接口、配置、注释和兼容逻辑。README、设计文档和接口说明直接描述当前有效的行为。
- 测试应覆盖最终需求的正常行为和失败边界。只有能保护长期业务约束或防止明确回归时，才补充针对旧行为的断言。
- 验证阶段由 Codex 完成后端自动化集成测试并报告结果。浏览器中的页面操作和交互验收由用户负责。
- 收尾时逐项检查：如果一开始就知道最终需求，这段代码、测试或说明还有必要吗？没有就删除。

2. **文档同步**
   - 开发中主动核对相关文档与当前实现。发现说明过期、与已确认的实现不一致，或缺少调用方需要的信息时，及时修正或补充对应文档。
   - 前后端各维护自己的文档。涉及另一端时链接到对应文档。
   - [后端 README](README.md)：后端启动、数据源配置或接口契约变化时更新。
   - [前端 README](../passkey-frontend/README.md)：前端启动、代理、构建或页面操作变化时更新。
   - [docs/requirements.md](docs/requirements.md)：用户确认业务需求，无需主动更新。
   - `AGENTS.md`：长期开发约定变化时更新对应条目。

3. **注释规范**

除非代码逻辑完全直白、没有任何业务语义或约束需要解释，否则默认应补充中文注释，不要省略。

- 不要求为每次小改动强行补注释，但涉及业务规则、权限边界、锁、回滚、对象存储、消息投递时，应优先补充注释。
- 注释应说明“为什么这样做”和“对应什么业务约束”，避免复述代码字面意思。
- 有多个步骤的业务流程，在各段代码上方用 `// 1. …`、`// 2. …`、`// 3. …` 标出主步骤。同一步内有需要说明的子步骤时，用 `// 1.1 …`、`// 1.2 …` 编号。编号按实际执行顺序，只标业务步骤。
- 若注释只针对单行代码，统一使用行末注释。
- 已有注释若与代码行为不一致，修改代码时应一并修正。

4. **问题上报**
   - 开发或审查中发现安全漏洞、逻辑错误或其他可能影响使用的问题，即使与当前改动无关，也应主动向用户报告。说明问题位置、触发条件和影响范围，区分已确认的问题与待核实的风险。

## 2. 项目架构

- 后端使用 Java 21、Spring Boot 4.2、Spring MVC 和 Spring Security。登录态使用 HTTP Session。

```text
PassKey/
└── passkey-backend/
    ├── AGENTS.md
    ├── README.md
    ├── compose.yaml
    ├── pom.xml
    └── src/main/
        ├── java/io/github/yush1x/passkeybackend/
        │   ├── PasskeyBackendApplication.java
        │   ├── auth/
        │   │   ├── AuthController.java
        │   │   ├── PasskeyCreationOptions.java
        │   │   └── RegistrationService.java
        │   ├── config/
        │   │   ├── JdbcWebAuthnOperations.java
        │   │   ├── LoginChallengeFilter.java
        │   │   └── SecurityConfig.java
        │   └── passkey/
        │       ├── PasskeyController.java
        │       └── PasskeyService.java
        └── resources/
            ├── application.yaml
            └── schema.sql
```
