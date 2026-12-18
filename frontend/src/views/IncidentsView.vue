<script setup lang="ts">
import { onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { api, errorText, qs, type S } from '../api/client'
import { can } from '../session'
import { useLive } from '../live'
import { ago, dt } from '../format'
import ErrorBanner from '../components/ErrorBanner.vue'
import StatusBadge from '../components/StatusBadge.vue'

const router = useRouter()
const incidents = ref<S['Incident'][]>([])
const state = ref('')
const error = ref<string | null>(null)
const form = reactive({ title: '', severity: 'medium' })

async function load() {
  try {
    incidents.value = (await api.get<S['Incident'][]>(`/api/v1/incidents${qs({ state: state.value })}`)).data
  } catch (e) {
    error.value = errorText(e)
  }
}
onMounted(load)
useLive(['incidents'], load)

async function create() {
  try {
    const r = await api.post<S['Incident']>('/api/v1/incidents', { title: form.title, severity: form.severity })
    await router.push(`/incidents/${r.data.id}`)
  } catch (e) {
    error.value = errorText(e)
  }
}
</script>

<template>
  <h1>Incidents</h1>
  <ErrorBanner :error="error" />
  <div class="row" style="margin-bottom: 12px">
    <label>State
      <select v-model="state" @change="load"><option value="">all</option><option v-for="s in ['new', 'triaged', 'investigating', 'resolved', 'closed']" :key="s">{{ s }}</option></select>
    </label>
    <form v-if="can('manage_incidents')" class="row" @submit.prevent="create">
      <label>Title <input v-model="form.title" name="incident_title" required size="40" /></label>
      <label>Severity <select v-model="form.severity"><option>critical</option><option>high</option><option>medium</option><option>low</option></select></label>
      <button type="submit" class="secondary">Open incident</button>
    </form>
  </div>
  <table data-testid="incidents-table">
    <thead><tr><th>Title</th><th>Severity</th><th>State</th><th>Owner</th><th>Alerts</th><th>Opened</th></tr></thead>
    <tbody>
      <tr v-for="i in incidents" :key="i.id" class="clickable" @click="router.push(`/incidents/${i.id}`)">
        <td><RouterLink :to="`/incidents/${i.id}`">{{ i.title }}</RouterLink></td>
        <td><StatusBadge :state="i.severity" /></td>
        <td><StatusBadge :state="i.state" /></td>
        <td>{{ i.owner_name ?? '—' }}</td>
        <td>{{ i.alert_count }}</td>
        <td :title="dt(i.created_at)">{{ ago(i.created_at) }}</td>
      </tr>
      <tr v-if="!incidents.length"><td colspan="6" class="muted">No incidents.</td></tr>
    </tbody>
  </table>
</template>
