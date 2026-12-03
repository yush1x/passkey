import { confirmPasskey, createCredential, mutate } from './auth.js'

async function checked(response, messages = {}) {
  if (!response.ok) {
    const message = messages[response.status] || 'Passkey 操作未完成，请重试。'
    throw Object.assign(new Error(message), { status: response.status })
  }
  return response
}

export async function listPasskeys() {
  const response = await checked(await fetch('/api/passkeys', { cache: 'no-store' }))
  return response.json()
}

export async function addPasskey(label) {
  // 1. 先使用账号已绑定的 Passkey 验证本次新增。
  const stepUp = await checked(await mutate('POST', '/api/passkeys/step-up/bind'))
  const proof = await confirmPasskey(await stepUp.json())
  const options = await checked(await mutate('POST', '/api/passkeys/options', proof), {
    403: '二次验证失败或已过期，请重新添加。',
  })
  // 2. 取得验证后签发的绑定参数，再创建并保存新凭证。
  const credential = await createCredential(await options.json())
  const response = await checked(await mutate('POST', '/api/passkeys/verify', { label, credential }), {
    400: '验证失败或绑定已过期，请重新添加。',
    409: '这把 Passkey 已绑定或正在绑定。',
  })
  return response.json()
}

export async function removePasskey(id) {
  const path = '/api/passkeys/' + encodeURIComponent(id)
  // 解绑需要用另一把凭证确认，确保账号仍有可用的登录方式。
  const stepUp = await checked(await mutate('POST', `${path}/step-up`), {
    404: '这把 Passkey 已解绑。',
    409: '必须保留至少一个 Passkey。',
  })
  const proof = await confirmPasskey(await stepUp.json())
  await checked(await mutate('DELETE', path, proof), {
    403: '二次验证失败或已过期，请重新解绑。',
    404: '这把 Passkey 已解绑。',
    409: '必须保留至少一个 Passkey。',
  })
}
