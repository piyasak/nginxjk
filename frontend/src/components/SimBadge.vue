<script setup lang="ts">
defineProps<{ simulated?: boolean | null }>()
</script>

<template>
  <span v-if="simulated" class="badge sim" title="Fixture data from the demo profile">simulated</span>
</template>
