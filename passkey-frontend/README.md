# PassKey 前端

## 目录结构

```text
passkey-frontend/
├── index.html
├── package.json
├── package-lock.json
├── vite.config.js
└── src/
    ├── main.js
    ├── App.vue
    ├── auth.js
    ├── PasskeySettings.vue
    ├── passkeys.js
    ├── ApiKeySettings.vue
    ├── apiKey.js
    └── styles.css
```

## 本地启动

准备 Node.js 22.12 或更高的受支持版本，以及支持 Passkey 的新版浏览器。先按[后端启动说明](../passkey-backend/README.md)启动服务，然后在本目录运行：

```sh
npm ci
npm run dev
```

打开 [http://localhost:5173](http://localhost:5173)。Vite 把接口请求代理到 `http://localhost:8080`，代理配置位于 [vite.config.js](vite.config.js)。

## 使用

1. 点击「创建账号」，输入用户名，按浏览器提示创建第一把 Passkey。
2. 点击「使用 Passkey 登录」，选择刚创建的凭证。
3. 登录后，在「Passkey」页查看设备名称、创建时间、上次使用时间和签名计数。添加时先用已有 Passkey 验证，再创建新凭证。解绑时用准备保留的另一把 Passkey 确认。
4. 在「API Key」页点击「创建 API Key」，用已绑定的 Passkey 确认后可复制明文。隐藏明文或离开页面后，再次查看时需要用 Passkey 验证。重置也需要验证，完成后页面显示新的脱敏值。首次使用前按[后端启动说明](../passkey-backend/README.md)配置加密密钥。

## 构建

```sh
npm run build
```
