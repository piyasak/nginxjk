<script setup lang="ts">
import { lang, setLang, t } from '../i18n'
</script>

<template>
  <button class="secondary lang-switch" type="button" :lang="lang === 'en' ? 'th' : 'en'" data-testid="lang-switch" @click="setLang(lang === 'en' ? 'th' : 'en')">
    {{ t('lang.switch') }}
  </button>
</template>
