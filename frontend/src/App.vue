<script setup lang="ts">
import { computed } from 'vue'
import { useRouter } from 'vue-router'
import { session, logout, can } from './session'

const router = useRouter()
const nav = computed(() =>
  [
    { to: '/', label: 'Overview', show: true },
    { to: '/routes', label: 'Routes', show: can('view_routes') },
    { to: '/upstreams', label: 'Upstreams', show: can('view_routes') },
    { to: '/certificates', label: 'Certificates', show: can('view_routes') },
    { to: '/import', label: 'Import nginx', show: can('save_route_draft') },
    { to: '/changes', label: 'Changes', show: can('view_routes') || can('view_inventory') },
    { to: '/swarm', label: 'Swarm', show: can('view_inventory') },
    { to: '/security', label: 'Security', show: can('read_events') },
    { to: '/incidents', label: 'Incidents', show: can('view_incidents') },
    { to: '/settings', label: 'Settings', show: can('manage_accounts') || can('manage_system') || can('view_audit') },
  ].filter((n) => n.show),
)

async function signOut() {
  await logout()
  await router.push('/login')
}
</script>

<template>
  <div v-if="session.me?.profile === 'demo'" class="demo-banner" data-testid="demo-banner">
    DEMO PROFILE — simulated inputs are enabled and labelled. Not for production use.
  </div>
  <div v-if="session.me" class="layout">
    <nav class="sidebar" aria-label="Main">
      <div class="brand">RustGate</div>
      <router-link v-for="n in nav" :key="n.to" :to="n.to" class="nav-link">{{ n.label }}</router-link>
      <div class="user">
        <div>{{ session.me.display_name }}</div>
        <div class="muted small">{{ session.me.grants.map((g) => g.role).join(', ') }}</div>
        <button class="link" data-testid="logout" @click="signOut">Sign out</button>
      </div>
    </nav>
    <main class="content">
      <router-view />
    </main>
  </div>
  <router-view v-else />
</template>
