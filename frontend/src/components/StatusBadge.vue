<script setup lang="ts">
import { computed } from 'vue'
import { stateClass } from '../format'

const props = defineProps<{ state?: string | null; label?: string }>()
const cls = computed(() => stateClass(props.state))
const text = computed(() => props.label ?? (props.state ? props.state.replace(/_/g, ' ') : 'unknown'))
</script>

<template>
  <span class="badge" :class="cls" :title="cls === 'unknown' ? 'Not observed recently: unknown, not healthy' : undefined">{{ text }}</span>
</template>
