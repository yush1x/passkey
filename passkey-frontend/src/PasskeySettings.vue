<script setup>
import { nextTick, onMounted, ref } from 'vue'
import { addPasskey, listPasskeys, removePasskey } from './passkeys.js'

defineProps({ supported: Boolean })
const emit = defineEmits(['session-expired'])
const keys = ref([])
const loading = ref(true)
const busy = ref(false)
const listError = ref('')
const actionError = ref('')
const notice = ref('')
const dialog = ref(null)
const labelInput = ref(null)
const label = ref('')
const selected = ref(null)
const dates = new Intl.DateTimeFormat('zh-CN', { dateStyle: 'medium', timeStyle: 'short' })

function formatDate(value) {
  return value ? dates.format(new Date(value)) : '—'
}

function handleSession(cause) {
  if (cause.status !== 401) return false
  emit('session-expired')
  return true
}

async function load() {
  loading.value = true
  listError.value = ''
  try {
    keys.value = await listPasskeys()
  } catch (cause) {
    if (!handleSession(cause)) listError.value = cause.message
  } finally {
    loading.value = false
  }
}

onMounted(load)

async function openDialog(key = null) {
  selected.value = key
  label.value = ''
  actionError.value = ''
  notice.value = ''
  await nextTick()
  dialog.value.showModal()
  if (!key) labelInput.value?.focus()
}

async function submit() {
  busy.value = true
  actionError.value = ''
  try {
    if (selected.value) {
      await removePasskey(selected.value.id)
      keys.value = keys.value.filter(key => key.id !== selected.value.id)
      notice.value = '已解绑 Passkey。'
    } else {
      const name = label.value.trim()
      if (!name) {
        actionError.value = '请输入设备名称。'
        return
      }
      keys.value = [...keys.value, await addPasskey(name)]
      notice.value = '已添加 Passkey。'
    }
    dialog.value.close()
    await load()
  } catch (cause) {
    if (handleSession(cause)) {
      dialog.value?.close()
    } else {
      actionError.value = cause.name === 'NotAllowedError' ? '设备验证已取消或超时。'
        : cause.name === 'InvalidStateError' ? '此设备上的 Passkey 已经绑定。' : cause.message
      if (selected.value && [404, 409].includes(cause.status)) await load()
    }
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <section id="passkeys" class="settings" aria-labelledby="passkeys-title">
    <header class="page-heading">
      <div>
        <h1 id="passkeys-title">Passkey</h1>
        <p class="muted">管理用于登录此账号的 Passkey。</p>
      </div>
      <button class="button primary" type="button" :disabled="!supported || loading || busy" @click="openDialog()">
        <span aria-hidden="true">+</span> 添加 Passkey
      </button>
    </header>

    <p v-if="!supported" class="notice" role="status">当前浏览器无法创建 Passkey。请通过 localhost 或 HTTPS 使用新版浏览器。</p>
    <p v-if="notice" class="notice" role="status">{{ notice }}</p>
    <p v-if="loading" class="notice" role="status">正在读取 Passkey…</p>
    <div v-else-if="listError" class="inline-error">
      <p class="error" role="alert">{{ listError }}</p>
      <button class="button secondary" type="button" @click="load">重试</button>
    </div>
    <p v-else-if="keys.length === 0" class="empty">此账号还没有 Passkey。</p>
    <ul v-else class="credential-list" aria-label="已绑定的 Passkey">
      <li v-for="key in keys" :key="key.id" class="credential-row">
        <div class="credential-details">
          <strong>{{ key.label }}</strong>
          <dl class="metadata">
            <div><dt>创建</dt><dd>{{ formatDate(key.created) }}</dd></div>
            <div><dt>上次使用</dt><dd>{{ formatDate(key.lastUsed) }}</dd></div>
            <div><dt>签名计数</dt><dd>{{ key.signCount }}</dd></div>
          </dl>
        </div>
        <button class="button secondary" type="button" :disabled="busy" :aria-label="'解绑 ' + key.label" @click="openDialog(key)">解绑</button>
      </li>
    </ul>
  </section>

  <dialog ref="dialog" aria-labelledby="dialog-title" @cancel="busy && $event.preventDefault()">
    <form @submit.prevent="submit">
      <h2 id="dialog-title">{{ selected ? '解绑 Passkey' : '添加 Passkey' }}</h2>
      <p v-if="selected" class="muted">请使用准备保留的另一把 Passkey，确认解绑「{{ selected.label }}」。</p>
      <label v-else class="field">
        设备名称
        <input ref="labelInput" v-model="label" maxlength="100" placeholder="例如 MacBook" required :disabled="busy">
      </label>
      <p v-if="!selected" class="muted">先用已绑定的 Passkey 验证，再创建新凭证。</p>
      <p v-if="actionError" class="error" role="alert">{{ actionError }}</p>
      <div class="dialog-actions">
        <button class="button secondary" type="button" :disabled="busy" @click="dialog.close()">取消</button>
        <button class="button" :class="selected ? 'danger' : 'primary'" :disabled="busy || !supported">
          {{ busy ? '正在处理…' : selected ? '确认解绑' : '继续' }}
        </button>
      </div>
    </form>
  </dialog>
</template>
