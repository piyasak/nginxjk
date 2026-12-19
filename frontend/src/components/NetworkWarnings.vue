<script setup lang="ts">
import { computed } from 'vue'
import { can } from '../session'

// One row per refused target. Built from the server's network_warnings: the server
// decides what is refused; this only explains it and points at the fix.
export interface BlockedTarget {
  pool: string
  address: string
  reason: string
  suggested_network?: string | null
}

const props = defineProps<{ items: BlockedTarget[] }>()

const suggestions = computed(() => [...new Set(props.items.map((i) => i.suggested_network).filter((s): s is string => !!s))])
const never = computed(() => props.items.filter((i) => !i.suggested_network))
const canApprove = computed(() => can('manage_allowlists'))
</script>

<template>
  <div v-if="items.length" class="warning" role="status" data-testid="network-warnings">
    <strong>The gateway will refuse {{ items.length === 1 ? 'this target' : `these ${items.length} targets` }} until the network is approved.</strong>
    Saving drafts still works, but a revision that uses them cannot be published.
    <ul>
      <li v-for="i in items" :key="`${i.pool}/${i.address}`">
        <span class="mono">{{ i.address }}</span> in pool {{ i.pool }}: {{ i.reason }}
      </li>
    </ul>
    <p v-if="suggestions.length && canApprove">
      <router-link :to="{ path: '/settings', query: { tab: 'gateway', approve: suggestions.join(',') } }" data-testid="approve-networks">
        Approve {{ suggestions.join(', ') }} in Settings → Gateway networks
      </router-link>
      <span class="muted small"> (opens the form pre-filled; nothing changes until you save)</span>
    </p>
    <p v-else-if="suggestions.length">
      Ask an administrator to approve {{ suggestions.join(', ') }} in Settings → Gateway networks.
    </p>
    <p v-if="never.length">
      {{ never.map((i) => i.address).join(', ') }} can never be an upstream (metadata, link-local, management or unroutable address). Replace
      {{ never.length === 1 ? 'it' : 'them' }}.
    </p>
  </div>
</template>
