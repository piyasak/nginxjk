<script setup lang="ts">
import { computed, ref } from 'vue'
import type { S } from '../api/client'
import { can } from '../session'

// UX-01 (H2): the order a newcomer must follow, derived only from real state. It stays on
// the Overview until the first route has served traffic, or until the user hides it.
const props = defineProps<{ gateway: S['Gateway']; routes: S['Overview']['routes']; pools: S['Pool'][] | null; pendingChanges: number }>()

const KEY = 'rustgate.firstRun.hidden'
const hidden = ref(false)
try {
  hidden.value = localStorage.getItem(KEY) === props.gateway.id
} catch {
  /* storage unavailable: always show */
}
function hide() {
  hidden.value = true
  try {
    localStorage.setItem(KEY, props.gateway.id)
  } catch {
    /* ignore */
  }
}

const blocked = computed(() => (props.pools ?? []).reduce((n, p) => n + (p.network_warnings?.length ?? 0), 0))
const firstHost = computed(() => props.routes[0]?.host ?? 'app.example.com')

const steps = computed(() => {
  const pools = props.pools ?? []
  const published = props.gateway.active_revision > 0
  return [
    {
      id: 'networks',
      title: 'Approve the networks your backends live in',
      done: props.gateway.approved_networks.length > 0 || (pools.length > 0 && blocked.value === 0),
      to: can('manage_allowlists') ? { path: '/settings', query: { tab: 'gateway' } } : null,
      link: 'Settings → Gateway networks',
      hint: can('manage_allowlists')
        ? 'Private and loopback addresses are refused until approved, for example 10.0.0.0/8. Public backends need nothing here.'
        : 'An administrator approves these. Public backends need nothing here.',
    },
    {
      id: 'pool',
      title: 'Create an upstream pool',
      // Pools are only fetched before the first route has traffic; a route cannot exist without one.
      done: props.pools ? pools.length > 0 && blocked.value === 0 : props.routes.length > 0,
      to: '/upstreams',
      link: 'Upstreams',
      hint: blocked.value
        ? `${blocked.value} target${blocked.value === 1 ? ' is' : 's are'} outside approved networks; Upstreams shows which.`
        : 'The backend addresses (host:port). Probe checks they answer.',
    },
    { id: 'route', title: 'Create a route', done: props.routes.length > 0, to: '/routes', link: 'Routes', hint: 'Which host and path go to which pool. Simulate shows the decision before anything is live.' },
    {
      id: 'publish',
      title: 'Publish it',
      done: published,
      to: props.pendingChanges > 0 ? '/changes' : '/routes',
      link: props.pendingChanges > 0 ? 'Changes (one is waiting)' : 'Routes → Review and publish',
      hint: 'Create a revision, propose it, then execute the change. Production gateways also need a second approver.',
    },
    {
      id: 'traffic',
      title: 'Send a test request',
      done: props.routes.some((r) => r.requests_15m > 0),
      to: null,
      link: '',
      hint: `curl -H "Host: ${firstHost.value}" http://<proxy address>/ (requests appear in the Routes table above within a minute)`,
    },
  ]
})
const doneCount = computed(() => steps.value.filter((s) => s.done).length)
const next = computed(() => steps.value.find((s) => !s.done)?.id)
// Someone who has published more than once is past first run, even if traffic is quiet now
// (requests are counted over 15 minutes only).
const show = computed(
  () => !hidden.value && can('save_route_draft') && props.gateway.active_revision <= 1 && doneCount.value < steps.value.length,
)
</script>

<template>
  <section v-if="show" class="panel checklist" data-testid="first-run" aria-labelledby="first-run-title">
    <div class="row checklist-head">
      <h2 id="first-run-title">Get your first route live</h2>
      <span class="muted small" data-testid="first-run-progress">{{ doneCount }} of {{ steps.length }} done</span>
      <button class="link-dark small" type="button" @click="hide">Hide</button>
    </div>
    <ol>
      <li v-for="s in steps" :key="s.id" :class="{ done: s.done, next: s.id === next }" :data-testid="`step-${s.id}`" :data-done="s.done">
        <span class="tick" aria-hidden="true">{{ s.done ? '✓' : '' }}</span>
        <span>
          <strong>{{ s.title }}</strong><span v-if="s.done" class="visually-hidden"> (done)</span>
          <router-link v-if="s.to && !s.done" :to="s.to" class="go">{{ s.link }} →</router-link>
          <span class="muted small hint" :class="{ mono: s.id === 'traffic' }">{{ s.hint }}</span>
        </span>
      </li>
    </ol>
    <p class="muted small">Optional: add colleagues under Settings → Users &amp; roles. It does not block publishing.</p>
  </section>
</template>
