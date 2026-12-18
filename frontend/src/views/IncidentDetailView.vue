<script setup lang="ts">
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute } from 'vue-router'
import { api, errorText, type S } from '../api/client'
import { can, session } from '../session'
import { useLive } from '../live'
import { dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'
import SimBadge from '../components/SimBadge.vue'

// Mirrors the server's state machine for button display only; the server decides.
const NEXT: Record<string, string[]> = {
  new: ['triaged'],
  triaged: ['investigating', 'closed'],
  investigating: ['resolved'],
  resolved: ['closed', 'investigating'],
  closed: ['investigating'],
}
const NEEDS_REASON = new Set(['investigating>resolved', 'triaged>closed'])

const route = useRoute()
const incident = ref<S['IncidentDetail'] | null>(null)
const error = ref<string | null>(null)
const form = reactive({ reason: '', outcome: '', note: '', assignToMe: false })

const id = computed(() => String(route.params.id))
const next = computed(() => NEXT[incident.value?.state ?? ''] ?? [])

async function load() {
  try {
    incident.value = (await api.get<S['IncidentDetail']>(`/api/v1/incidents/${id.value}`)).data
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['incidents', 'alerts'], load)

async function transition(to: string) {
  if (!incident.value) return
  error.value = null
  if (NEEDS_REASON.has(`${incident.value.state}>${to}`) && !form.reason.trim()) {
    error.value = 'A resolution reason is required for this transition.'
    return
  }
  try {
    await api.post(`/api/v1/incidents/${incident.value.id}/transition`, {
      to,
      expected_version: incident.value.version,
      reason: form.reason || null,
      outcome: form.outcome || null,
      owner: form.assignToMe ? session.me?.user_id : null,
    })
    form.reason = ''
    form.outcome = ''
    form.assignToMe = false
    await load()
  } catch (e) {
    error.value = errorText(e)
    await load()
  }
}

async function addNote() {
  if (!incident.value || !form.note.trim()) return
  try {
    await api.post(`/api/v1/incidents/${incident.value.id}/notes`, { note: form.note })
    form.note = ''
    await load()
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <ErrorBanner :error="error" />
  <template v-if="incident">
    <h1>{{ incident.title }} <StatusBadge :state="incident.state" data-testid="incident-state" /></h1>
    <div class="panel stack">
      <div><strong>Severity</strong> <StatusBadge :state="incident.severity" /> · <strong>Owner</strong> {{ incident.owner_name ?? 'unassigned' }} · version {{ incident.version }}</div>
      <div v-if="incident.resolution"><strong>Resolution</strong> {{ incident.resolution }}</div>
      <div v-if="incident.outcome"><strong>Outcome</strong> {{ incident.outcome }}</div>
    </div>

    <div v-if="can('manage_incidents')" class="panel">
      <h2>Transition</h2>
      <div class="row">
        <label>Reason / resolution <input v-model="form.reason" name="reason" size="40" /></label>
        <label>Outcome
          <select v-model="form.outcome"><option value="">—</option><option value="true_positive">true positive</option><option value="false_positive">false positive</option><option value="benign">benign</option></select>
        </label>
        <label class="inline"><input v-model="form.assignToMe" type="checkbox" /> Assign to me</label>
      </div>
      <div class="row" style="margin-top: 8px">
        <button v-for="to in next" :key="to" :data-testid="`to-${to}`" @click="transition(to)">Move to {{ to }}</button>
      </div>
    </div>

    <h2>Linked alerts</h2>
    <table>
      <thead><tr><th>Severity</th><th>Title</th><th>Rule</th><th>Status</th></tr></thead>
      <tbody>
        <tr v-for="a in incident.alerts" :key="a.id"><td><StatusBadge :state="a.severity" /></td><td>{{ a.title }} <SimBadge :simulated="a.simulated" /></td><td>{{ a.rule_id }}</td><td>{{ a.status }}</td></tr>
        <tr v-if="!incident.alerts.length"><td colspan="4" class="muted">None.</td></tr>
      </tbody>
    </table>

    <h2>History (append-only)</h2>
    <table data-testid="incident-history">
      <thead><tr><th>When</th><th>Actor</th><th>Event</th><th>Note</th></tr></thead>
      <tbody>
        <tr v-for="h in incident.history" :key="h.id">
          <td>{{ dt(h.event_time) }}</td><td>{{ h.actor_name ?? 'system' }}</td>
          <td>{{ h.kind }}<span v-if="h.to_state"> {{ h.from_state }} → {{ h.to_state }}</span></td>
          <td class="small">{{ h.note }}</td>
        </tr>
      </tbody>
    </table>
    <form v-if="can('manage_incidents')" class="row" style="margin-top: 12px" @submit.prevent="addNote">
      <label style="flex: 1">Add note (secrets are redacted on save) <textarea v-model="form.note" name="note" rows="2" /></label>
      <button type="submit">Add note</button>
    </form>
  </template>
</template>
