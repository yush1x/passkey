<script setup>
import { onMounted, onUnmounted, ref } from 'vue'
import { currentUser, register, signIn, signOut, supportsPasskeys } from './auth.js'
import PasskeySettings from './PasskeySettings.vue'
import ApiKeySettings from './ApiKeySettings.vue'

const user = ref(null)
const username = ref('')
const registering = ref(false)
const ready = ref(false)
const busy = ref(false)
const error = ref('')
const notice = ref('')
const supported = supportsPasskeys()
const page = ref(location.hash === '#api-key' ? 'api-key' : 'passkeys')

function syncPage() {
  page.value = location.hash === '#api-key' ? 'api-key' : 'passkeys'
}

async function run(action) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try {
    await action()
  } catch (cause) {
    error.value = cause.name === 'NotAllowedError' ? 'Passkey 操作已取消或超时。' : cause.message
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  window.addEventListener('hashchange', syncPage)
  await run(async () => { user.value = await currentUser() })
  ready.value = true
})
onUnmounted(() => window.removeEventListener('hashchange', syncPage))

function switchMode() {
  registering.value = !registering.value
  error.value = ''
  notice.value = ''
}

function submit() {
  return run(async () => {
    if (!registering.value) {
      user.value = await signIn()
      return
    }
    await register(username.value)
    username.value = ''
    registering.value = false
    notice.value = '账号已创建。请使用刚添加的 Passkey 登录。'
  })
}

function logout() {
  return run(async () => {
    await signOut()
    user.value = null
    notice.value = '已退出登录。'
  })
}

function sessionExpired() {
  user.value = null
  error.value = '登录会话已结束，请重新登录。'
}
</script>

<template>
  <main v-if="!ready" class="loading-page" aria-busy="true">正在读取会话…</main>

  <div v-else-if="user" class="workspace">
    <aside class="sidebar" aria-label="账号设置">
      <div class="brand"><span class="brand-mark" aria-hidden="true">P</span> PassKey</div>
      <nav class="navigation" aria-label="设置">
        <a class="nav-item" href="#passkeys" :aria-current="page === 'passkeys' ? 'page' : undefined">Passkey</a>
        <a class="nav-item" href="#api-key" :aria-current="page === 'api-key' ? 'page' : undefined">API Key</a>
      </nav>
      <div class="account">
        <span class="avatar" aria-hidden="true">{{ Array.from(user.username)[0]?.toUpperCase() }}</span>
        <span class="account-name" :title="user.username">{{ user.username }}</span>
        <button class="button quiet signout" type="button" :disabled="busy" @click="logout">退出</button>
      </div>
    </aside>
    <main class="main-content">
      <p v-if="error" class="error" role="alert">{{ error }}</p>
      <ApiKeySettings v-if="page === 'api-key'" :supported="supported" @session-expired="sessionExpired" />
      <PasskeySettings v-else :supported="supported" @session-expired="sessionExpired" />
    </main>
  </div>

  <main v-else class="auth-page">
    <div class="brand auth-brand"><span class="brand-mark" aria-hidden="true">P</span> PassKey</div>
    <section class="auth-content" aria-labelledby="auth-title">
      <h1 id="auth-title">{{ registering ? '创建账号' : '登录 PassKey' }}</h1>
      <p class="muted">{{ registering ? '填写用户名，然后创建你的第一把 Passkey。' : '使用已绑定的 Passkey 登录你的账号。' }}</p>
      <form class="auth-form" @submit.prevent="submit">
        <label v-if="registering" class="field">
          用户名
          <input v-model="username" autocomplete="username" maxlength="100" required :disabled="busy">
        </label>
        <button class="button primary" :disabled="busy || !supported">
          {{ busy ? '正在处理…' : registering ? '创建 Passkey' : '使用 Passkey 登录' }}
        </button>
      </form>
      <button class="button quiet" type="button" :disabled="busy" @click="switchMode">
        {{ registering ? '返回登录' : '创建账号' }}
      </button>
      <p v-if="notice" class="notice" role="status">{{ notice }}</p>
      <p v-if="!supported" class="error" role="alert">请通过 localhost 或 HTTPS 使用支持 Passkey 的新版浏览器。</p>
      <p v-if="error" class="error" role="alert">{{ error }}</p>
    </section>
  </main>
</template>
