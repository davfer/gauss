<script setup lang="ts">
import type { ClientInfo } from '@/types/auth'
import { ShieldCheck } from '@lucide/vue'

defineProps<{
  client: ClientInfo
}>()
</script>

<template>
  <div class="flex items-center gap-3.5 p-3 rounded-2xl bg-slate-900/60 border border-slate-800/80 backdrop-blur-md">
    <div class="relative flex-shrink-0">
      <img
        v-if="client.logoUrl"
        :src="client.logoUrl"
        :alt="client.clientName"
        class="w-11 h-11 rounded-xl object-cover ring-1 ring-white/10 shadow-md"
      />
      <div
        v-else
        class="w-11 h-11 rounded-xl bg-gradient-to-tr from-indigo-600 to-violet-500 flex items-center justify-center text-white font-bold text-lg shadow-md ring-1 ring-white/10"
      >
        {{ client.clientName.charAt(0).toUpperCase() }}
      </div>
      <div
        v-if="client.verified"
        class="absolute -bottom-1 -right-1 bg-emerald-500 text-slate-950 p-0.5 rounded-full ring-2 ring-slate-900"
        title="Verified OAuth 2.0 Client Application"
      >
        <ShieldCheck class="w-3.5 h-3.5" />
      </div>
    </div>

    <div class="flex flex-col min-w-0 flex-1">
      <div class="flex items-center gap-1.5">
        <span class="text-xs font-semibold uppercase tracking-wider text-slate-400">Requesting Access</span>
      </div>
      <h2 class="text-sm font-semibold text-slate-100 truncate">
        {{ client.clientName }}
      </h2>
    </div>

    <div class="flex-shrink-0">
      <span class="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-medium bg-indigo-500/10 text-indigo-300 border border-indigo-500/20">
        OIDC v1.0
      </span>
    </div>
  </div>
</template>
