<script setup lang="ts">
import { ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { api, errorText } from '../api/client'
import { loadSession, session } from '../session'
import ErrorBanner from '../components/ErrorBanner.vue'

const route = useRoute()
const router = useRouter()
const username = ref('')
const password = ref('')
const displayName = ref('')
const error = ref<string | null>(null)
const busy = ref(false)

async function finish() {
  session.loaded = false
  await loadSession()
  await router.push(typeof route.query.next === 'string' ? route.query.next : '/')
}

async function login() {
  busy.value = true
  error.value = null
  try {
    await api.post('/api/v1/session', { username: username.value, password: password.value })
    await finish()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

async function bootstrap() {
  busy.value = true
  error.value = null
  try {
    await api.post('/api/v1/bootstrap', { username: username.value, display_name: displayName.value || username.value, password: password.value })
    await api.post('/api/v1/session', { username: username.value, password: password.value })
    await finish()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div class="login panel">
    <h1>RustGate</h1>
    <ErrorBanner :error="error" />
    <form v-if="!session.bootstrapAvailable" class="stack" @submit.prevent="login">
      <label>Username <input v-model="username" name="username" autocomplete="username" required /></label>
      <label>Password <input v-model="password" name="password" type="password" autocomplete="current-password" required /></label>
      <button type="submit" :disabled="busy" data-testid="login">Sign in</button>
    </form>
    <form v-else class="stack" @submit.prevent="bootstrap">
      <div class="notice">No administrator exists yet. Create the first administrator (allowed from the controller host only).</div>
      <label>
        Username
        <input v-model="username" name="username" required pattern="[a-z0-9._\-]{3,64}" aria-describedby="username-rule" />
        <span id="username-rule" class="small">3–64 characters: lowercase letters, digits, dot, underscore or hyphen.</span>
      </label>
      <label>Display name <input v-model="displayName" name="display_name" /></label>
      <label>Password (12+ characters) <input v-model="password" name="password" type="password" minlength="12" autocomplete="new-password" required /></label>
      <button type="submit" :disabled="busy" data-testid="bootstrap">Create administrator</button>
    </form>
  </div>
</template>
