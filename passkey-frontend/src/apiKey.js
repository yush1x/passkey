import { confirmPasskey, mutate } from './auth.js'

const path = '/api/api-key'

async function read(response, overrides = {}) {
  if (!response.ok) {
    const messages = {
      403: '二次验证无效或已过期，请重试。',
      404: '请先创建 API Key。',
      409: 'API Key 已创建。查看明文需要验证 Passkey。',
      503: '后端尚未配置 API Key 加密密钥。',
      ...overrides,
    }
    throw Object.assign(new Error(messages[response.status] || 'API Key 操作未完成，请重试。'), {
      status: response.status,
    })
  }
  return response.json()
}

export async function getApiKeySummary() {
  return read(await fetch(path, { cache: 'no-store' }))
}

export async function createApiKey() {
  return confirmApiKeyAction('create')
}

export async function confirmApiKeyAction(action) {
  // 1. 获取绑定到本次操作的 Challenge，并用已绑定的 Passkey 签名。
  const options = await read(await mutate('POST', `${path}/step-up/options`, { action }))
  const proof = await confirmPasskey(options)
  // 2. 在同一次请求中提交断言并执行操作。
  const endpoint = action === 'create' ? path : `${path}/${action}`
  return read(await mutate('POST', endpoint, proof))
}
