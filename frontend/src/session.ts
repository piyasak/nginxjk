import { reactive } from 'vue'
import { api, setCsrf, type S } from './api/client'

export const session = reactive<{ me: S['Me'] | null; loaded: boolean; bootstrapAvailable: boolean }>({
  me: null,
  loaded: false,
  bootstrapAvailable: false,
})

export async function loadSession(): Promise<void> {
  try {
    const r = await api.get<S['Me']>('/api/v1/session')
    session.me = r.data
    setCsrf(r.data.csrf_token)
  } catch {
    session.me = null
    try {
      session.bootstrapAvailable = (await api.get<S['BootstrapStatus']>('/api/v1/bootstrap')).data.available
    } catch {
      session.bootstrapAvailable = false
    }
  }
  session.loaded = true
}

/// UI hint only: the server enforces every permission and scope.
export function can(permission: string): boolean {
  return session.me?.permissions.includes(permission) ?? false
}

export async function logout(): Promise<void> {
  try {
    await api.del('/api/v1/session')
  } finally {
    session.me = null
    setCsrf('')
  }
}
