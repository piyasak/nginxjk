// Live validation for the Websites flow: POST /api/v1/sites/check (read-only) shortly
// after each change. Responses that arrive out of order are ignored.
import { ref, watch, type Ref } from 'vue'
import { api, errorText, type S } from './api/client'
import { toInput, type SiteDraft } from './sites'

export function useSiteCheck(draft: Ref<SiteDraft>, gatewayId: Ref<string | undefined>, delayMs = 300) {
  const result = ref<S['SiteCheck'] | null>(null)
  const checking = ref(false)
  const error = ref<string | null>(null)
  let timer: ReturnType<typeof setTimeout> | undefined
  let seq = 0

  async function run(): Promise<void> {
    const mine = ++seq
    if (!draft.value.host.trim()) {
      result.value = null
      checking.value = false
      return
    }
    checking.value = true
    try {
      const r = await api.post<S['SiteCheck']>('/api/v1/sites/check', toInput(draft.value, gatewayId.value))
      if (mine === seq) {
        result.value = r.data
        error.value = null
      }
    } catch (e) {
      if (mine === seq) error.value = errorText(e)
    } finally {
      if (mine === seq) checking.value = false
    }
  }

  watch(
    [draft, gatewayId],
    () => {
      clearTimeout(timer)
      checking.value = true
      timer = setTimeout(() => void run(), delayMs)
    },
    { deep: true, immediate: true },
  )

  return { result, checking, error, run }
}
