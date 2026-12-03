function csrfToken() {
  return document.cookie.match(/(?:^|;\s*)XSRF-TOKEN=([^;]+)/)?.[1]
}

export async function mutate(method, path, body) {
  let token = csrfToken()
  if (!token) {
    // 匿名请求返回 401 时，Spring Security 仍会下发 CSRF Cookie。
    await currentUser()
    token = csrfToken()
    if (!token) throw new Error('无法获取 CSRF Token，请检查浏览器是否允许 Cookie。')
  }
  return fetch(path, {
    method,
    headers: {
      'X-XSRF-TOKEN': token,
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

async function post(path, body) {
  const response = await mutate('POST', path, body)
  if (response.status === 409) throw new Error('用户名或 Passkey 已存在。')
  if (response.status === 403) throw new Error('页面会话已过期，请重试。')
  if (!response.ok) throw new Error('Passkey 操作未完成，请重试。')
  return response
}

export function supportsPasskeys() {
  const credential = window.PublicKeyCredential
  return window.isSecureContext &&
    typeof credential?.parseCreationOptionsFromJSON === 'function' &&
    typeof credential?.parseRequestOptionsFromJSON === 'function' &&
    typeof credential?.prototype.toJSON === 'function'
}

export async function currentUser() {
  const response = await fetch('/api/me', { cache: 'no-store' })
  if (response.status === 401) return null
  if (!response.ok) throw new Error('无法读取当前会话，请检查后端是否启动。')
  return response.json()
}

export async function createCredential(options) {
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options)
  const credential = await navigator.credentials.create({ publicKey })
  if (!credential) throw new Error('未创建 Passkey。')

  // 由浏览器将凭证数据转成 JSON 可传输的 Base64URL 字段。
  return credential.toJSON()
}

async function getAssertion(options) {
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options)
  const assertion = await navigator.credentials.get({ publicKey })
  if (!assertion) throw new Error('未选择 Passkey。')
  return assertion.toJSON()
}

export async function confirmPasskey({ challengeId, publicKey }) {
  return { challengeId, assertion: await getAssertion(publicKey) }
}

export async function register(username) {
  const response = await post('/api/register/options', { username })
  const credential = await createCredential(await response.json())
  await post('/api/register/finish', { credential })
}

export async function signIn() {
  // 1. 获取当前会话的 Challenge，请认证器用已有凭证签名。
  const response = await post('/webauthn/authenticate/options')
  const assertion = await getAssertion(await response.json())

  // 2. 由服务端验证签名并建立会话，再读取已登录账号。
  await post('/login/webauthn', assertion)
  const user = await currentUser()
  if (!user) throw new Error('无法建立登录会话，请重新登录。')
  return user
}

export async function signOut() {
  await post('/logout')
}
