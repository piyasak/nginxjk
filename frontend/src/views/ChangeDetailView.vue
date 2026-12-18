<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { api, errorText, idempotencyKey, type S } from '../api/client'
import { can, session } from '../session'
import { useLive } from '../live'
import { dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'
import DiffList from '../components/DiffList.vue'

const route = useRoute()
const change = ref<S['ChangeDetail'] | null>(null)
const revision = ref<S['RevisionDetail'] | null>(null)
const error = ref<string | null>(null)
const busy = ref(false)
// One key per execute intent: a retried click after a network failure reuses it.
let execKey = idempotencyKey()
let timer: ReturnType<typeof setInterval> | null = null

const id = computed(() => String(route.params.id))
// Mirrors the server: once queued (a job exists) or rejected, a change is never executed again.
const terminal = computed(() => !!change.value?.job || ['rejected', 'cancelled', 'succeeded', 'failed'].includes(change.value?.status ?? ''))
const jobDone = computed(() => ['succeeded', 'failed', 'partial', 'unknown'].includes(change.value?.job?.status ?? ''))
const payload = computed(() => (change.value?.payload ?? {}) as Record<string, unknown>)
const validApprovals = computed(() => (change.value?.approvals ?? []).filter((a) => a.digest === change.value?.digest && new Date(a.expires_at) > new Date()))
const canExecute = computed(
  () => can('execute_change') && change.value && ['ready', 'approved', 'pending_approval', 'expired'].includes(change.value.status) && (!change.value.requires_approval || validApprovals.value.length > 0),
)

async function load() {
  try {
    change.value = (await api.get<S['ChangeDetail']>(`/api/v1/changes/${id.value}`)).data
    const revId = (payload.value.revision_id ?? payload.value.target_revision_id) as string | undefined
    if (revId && (!revision.value || revision.value.id !== revId)) {
      revision.value = (await api.get<S['RevisionDetail']>(`/api/v1/revisions/${revId}`)).data
    }
    if (jobDone.value && timer) {
      clearInterval(timer)
      timer = null
    }
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(() => {
  load()
  timer = setInterval(() => change.value?.job && !jobDone.value && load(), 1500)
})
onBeforeUnmount(() => timer && clearInterval(timer))
watch(id, () => {
  revision.value = null
  execKey = idempotencyKey()
  load()
})
useLive(['changes', 'jobs'], load)

async function approve() {
  if (!change.value) return
  busy.value = true
  error.value = null
  try {
    await api.post(`/api/v1/changes/${change.value.id}/approve`, { digest: change.value.digest })
    await load()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}

async function execute() {
  if (!change.value) return
  busy.value = true
  error.value = null
  try {
    await api.post<S['Accepted']>(`/api/v1/changes/${change.value.id}/execute`, {}, { 'idempotency-key': execKey })
    await load()
  } catch (e) {
    error.value = errorText(e)
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <ErrorBanner :error="error" />
  <template v-if="change">
    <h1>{{ change.summary }} <StatusBadge :state="change.status" /></h1>
    <div class="panel stack">
      <div><strong>Kind</strong> {{ change.kind }} · <strong>Environment</strong> {{ change.environment }} · <strong>Resource</strong> {{ change.resource_type }} {{ change.resource_id.slice(0, 12) }}</div>
      <div><strong>Requested by</strong> {{ change.requested_by_name }} at {{ dt(change.created_at) }}</div>
      <div class="mono">change digest {{ change.digest }}</div>
      <div class="small muted">Approval binds to this digest. If the target drifts, the server refuses execution and a new change is required.</div>
      <pre v-if="Object.keys(payload).length">{{ JSON.stringify(payload, null, 2) }}</pre>
    </div>

    <div v-if="revision" class="panel">
      <h2>Revision {{ revision.number }} diff</h2>
      <div v-for="(iss, i) in revision.issues" :key="i" class="error">{{ iss.code }}: {{ iss.message }}</div>
      <DiffList :diff="revision.redacted_diff" />
    </div>

    <div class="panel">
      <h2>Approvals</h2>
      <p v-if="!change.requires_approval" class="muted">This change does not require approval in {{ change.environment }}.</p>
      <ul v-else data-testid="approvals">
        <li v-for="a in change.approvals" :key="a.id">
          {{ a.approver_name }} approved at {{ dt(a.created_at) }}
          <span v-if="a.digest !== change.digest" class="badge bad">digest mismatch</span>
          <span v-else-if="new Date(a.expires_at) < new Date()" class="badge warn">expired</span>
          <span v-else class="badge ok">valid until {{ dt(a.expires_at) }}</span>
        </li>
        <li v-if="!change.approvals.length" class="muted">No approvals yet.</li>
      </ul>
      <div class="row">
        <button v-if="change.can_approve && !terminal" data-testid="approve" :disabled="busy" @click="approve">Approve digest</button>
        <span v-else-if="change.requires_approval && change.requested_by === session.me?.user_id" class="muted small">You requested this change; another eligible user must approve it.</span>
        <button v-if="canExecute && !terminal" data-testid="execute" :disabled="busy" @click="execute">Execute</button>
      </div>
    </div>

    <div v-if="change.job" class="panel" data-testid="job">
      <h2>Job <StatusBadge :state="change.job.status" /></h2>
      <div class="small">Started {{ dt(change.job.started_at) }} · finished {{ dt(change.job.finished_at) }}</div>
      <div v-if="change.job.error" class="error">{{ change.job.error }}</div>
      <pre>{{ JSON.stringify(change.job.progress, null, 2) }}</pre>
    </div>
  </template>
</template>
