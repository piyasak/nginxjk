<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, errorText, qs, type S } from '../api/client'
import { can } from '../session'
import { useLive } from '../live'
import { ago, dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'

const router = useRouter()
const changes = ref<S['Change'][]>([])
const revisions = ref<S['Revision'][]>([])
const status = ref('')
const error = ref<string | null>(null)

async function load() {
  try {
    const [c, r] = await Promise.all([
      api.get<S['Change'][]>(`/api/v1/changes${qs({ status: status.value })}`),
      can('view_routes') ? api.get<S['Revision'][]>('/api/v1/revisions') : Promise.resolve({ data: [] as S['Revision'][] }),
    ])
    changes.value = c.data
    revisions.value = r.data
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['changes', 'jobs', 'revisions'], load)

async function rollback(rev: S['Revision']) {
  error.value = null
  try {
    const ch = await api.post<S['Change']>('/api/v1/changes', { kind: 'rollback', target_revision_id: rev.id })
    await router.push(`/changes/${ch.data.id}`)
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <h1>Changes</h1>
  <ErrorBanner :error="error" />
  <div class="row" style="margin-bottom: 12px">
    <label>Status
      <select v-model="status" @change="load">
        <option value="">all</option>
        <option v-for="s in ['pending_approval', 'approved', 'ready', 'queued', 'succeeded', 'failed', 'partial', 'unknown', 'rejected', 'expired']" :key="s" :value="s">{{ s }}</option>
      </select>
    </label>
  </div>
  <table data-testid="changes-table">
    <thead><tr><th>Summary</th><th>Kind</th><th>Environment</th><th>Requested by</th><th>Created</th><th>Status</th></tr></thead>
    <tbody>
      <tr v-for="c in changes" :key="c.id" class="clickable" @click="router.push(`/changes/${c.id}`)">
        <td><RouterLink :to="`/changes/${c.id}`">{{ c.summary }}</RouterLink></td>
        <td>{{ c.kind }}</td>
        <td>{{ c.environment }}</td>
        <td>{{ c.requested_by_name }}</td>
        <td :title="dt(c.created_at)">{{ ago(c.created_at) }}</td>
        <td><StatusBadge :state="c.status" /></td>
      </tr>
      <tr v-if="!changes.length"><td colspan="6" class="muted">No changes.</td></tr>
    </tbody>
  </table>

  <template v-if="revisions.length">
    <h2>Revisions</h2>
    <table data-testid="revisions-table">
      <thead><tr><th>#</th><th>Status</th><th>Source</th><th>Published</th><th>Digest</th><th></th></tr></thead>
      <tbody>
        <tr v-for="r in revisions" :key="r.id">
          <td>{{ r.number }} <span v-if="r.active" class="badge ok">active</span></td>
          <td>{{ r.status }}</td>
          <td>{{ r.source }}<span v-if="r.rollback_of" class="small muted"> (rollback)</span></td>
          <td>{{ dt(r.published_at) }}</td>
          <td class="mono">{{ r.digest.slice(0, 16) }}</td>
          <td>
            <button v-if="!r.active && r.published_at && can('propose_publish')" class="secondary" :data-testid="`rollback-${r.number}`" @click="rollback(r)">
              Propose rollback
            </button>
          </td>
        </tr>
      </tbody>
    </table>
  </template>
</template>
