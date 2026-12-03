<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import { confirmApiKeyAction, createApiKey, getApiKeySummary } from './apiKey.js'

defineProps({ supported: Boolean })
const emit = defineEmits(['session-expired'])
const summary = ref(null)
const plaintext = ref('')
const resetDialog = ref(null)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const dates = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })

async function run(action) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await action()
  } catch (cause) {
    if (cause.status === 401) emit('session-expired')
    else error.value = cause.name === 'NotAllowedError' ? 'Passkey 验证已取消或超时。' : cause.message
  } finally {
    busy.value = false
  }
}

function load() {
  return run(async () => { summary.value = await getApiKeySummary() })
}

function create() {
  return run(async () => {
    try {
      const { key, maskedKey, updatedAt } = await createApiKey()
      // 创建时的明文只保留在当前页面，隐藏或离开页面后需重新验证。
      summary.value = { maskedKey, updatedAt }
      plaintext.value = key
      notice.value = 'API Key 已创建。请复制保存，关闭后再次查看需要验证 Passkey。'
    } catch (cause) {
      if (cause.status === 409) summary.value = await getApiKeySummary()
      throw cause
    }
  })
}

function reveal() {
  return run(async () => { plaintext.value = (await confirmApiKeyAction('reveal')).key })
}

function copy() {
  return run(async () => {
    try {
      await navigator.clipboard.writeText(plaintext.value)
      notice.value = '已复制 API Key。'
    } catch {
      throw new Error('无法访问剪贴板，请选中明文并手动复制。')
    }
  })
}

function hide() {
  plaintext.value = ''
  notice.value = ''
  error.value = ''
}

function reset() {
  resetDialog.value.close()
  plaintext.value = ''
  return run(async () => {
    summary.value = await confirmApiKeyAction('reset')
    notice.value = '已重置 API Key。'
  })
}

onMounted(() => {
  // 浏览器缓存页面时也清除明文，返回该页需要重新验证。
  window.addEventListener('pagehide', hide)
  load()
})
onUnmounted(() => window.removeEventListener('pagehide', hide))
</script>

<template>
  <section id="api-key" class="settings" aria-labelledby="api-key-title" :aria-busy="busy">
    <header class="page-heading">
      <div>
        <h1 id="api-key-title">API Key</h1>
        <p class="muted">模拟生产环境密钥</p>
      </div>
    </header>
    <div v-if="summary?.maskedKey" class="credential-list">
      <div class="credential-row">
        <div class="credential-details">
          <code class="api-key-value">{{ plaintext || summary.maskedKey }}</code>
          <dl class="metadata">
            <div><dt>上次更新</dt><dd>{{ dates.format(new Date(summary.updatedAt)) }}</dd></div>
          </dl>
        </div>
        <div class="api-key-actions">
          <template v-if="plaintext">
            <button type="button" class="button primary" :disabled="busy" @click="copy">复制 API Key</button>
            <button type="button" class="button secondary" :disabled="busy" @click="hide">隐藏明文</button>
          </template>
          <button v-else type="button" class="button secondary" :disabled="busy || !supported" @click="reveal">查看明文</button>
          <button type="button" class="button secondary" :disabled="busy || !supported" @click="resetDialog.showModal()">重置</button>
        </div>
      </div>
      <p v-if="!supported" class="notice">请使用支持 Passkey 的浏览器完成验证。</p>
    </div>
    <div v-else-if="summary" class="credential-list">
      <div class="credential-row">
        <p class="muted">尚未创建 API Key。</p>
        <button type="button" class="button primary" :disabled="busy || !supported" @click="create">
          {{ busy ? '正在创建…' : '创建 API Key' }}
        </button>
      </div>
      <p v-if="!supported" class="notice">请使用支持 Passkey 的浏览器完成验证。</p>
    </div>
    <p v-else-if="busy" class="notice" role="status">正在读取 API Key…</p>
    <p v-if="error" class="error" role="alert">{{ error }}</p>
    <button v-if="!summary && error" class="button secondary" type="button" :disabled="busy" @click="load">重试</button>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>

    <dialog ref="resetDialog" aria-labelledby="reset-key-title">
      <form @submit.prevent="reset">
        <h2 id="reset-key-title">重置 API Key</h2>
        <p class="muted">使用 Passkey 确认后，当前密钥将被新密钥替换。</p>
        <div class="dialog-actions">
          <button type="button" class="button secondary" autofocus @click="resetDialog.close()">取消</button>
          <button class="button danger">确认重置</button>
        </div>
      </form>
    </dialog>
  </section>
</template>

<style scoped>
.api-key-value { overflow-wrap: anywhere; }
.api-key-actions { display: flex; flex: none; flex-wrap: wrap; gap: 8px; }
@media (max-width: 480px) {
  .credential-row { flex-wrap: wrap; }
}
</style>
