<script setup lang="ts">
defineProps<{ diff: unknown[] }>()
type Entry = { kind?: string; label?: string; change?: string; fields?: { field: string; before: unknown; after: unknown }[] }
const asEntry = (d: unknown) => d as Entry
const show = (v: unknown) => (v === undefined || v === null ? '∅' : typeof v === 'string' ? v : JSON.stringify(v))
</script>

<template>
  <p v-if="!diff.length" class="muted">No changes against the active revision.</p>
  <ul v-else class="mono" data-testid="diff">
    <li v-for="(d, i) in diff" :key="i" :class="{ 'diff-add': asEntry(d).change === 'added', 'diff-remove': asEntry(d).change === 'removed' }">
      {{ asEntry(d).change }} {{ asEntry(d).kind }} {{ asEntry(d).label }}
      <ul v-if="asEntry(d).fields">
        <li v-for="f in asEntry(d).fields" :key="f.field">{{ f.field }}: {{ show(f.before) }} → {{ show(f.after) }}</li>
      </ul>
    </li>
  </ul>
</template>
