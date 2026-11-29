<script setup lang="ts">
import { ref, onMounted, onUnmounted } from 'vue'
import { CheckCircle2, RotateCcw, ExternalLink } from '@lucide/vue'

const props = defineProps<{
  redirectUrl: string | null
}>()

const emit = defineEmits<{
  (e: 'restart'): void
}>()

const countdown = ref(5)
let timer: any = null

onMounted(() => {
  timer = setInterval(() => {
    if (countdown.value > 1) {
      countdown.value--
    } else {
      clearInterval(timer)
      // If we have a redirect url in real scenario, we redirect:
      // window.location.href = props.redirectUrl!
    }
  }, 1000)
})

onUnmounted(() => {
  if (timer) clearInterval(timer)
})

const handleManualRedirect = () => {
  if (props.redirectUrl) {
    window.location.href = props.redirectUrl
  }
}
</script>

<template>
  <div class="space-y-6 text-center">
    <div class="inline-flex p-4 rounded-3xl bg-emerald-500/10 text-emerald-400 border border-emerald-500/20 shadow-xl shadow-emerald-500/10 animate-bounce">
      <CheckCircle2 class="w-12 h-12" />
    </div>

    <div>
      <h1 class="text-2xl font-bold tracking-tight text-white">
        Authentication Successful
      </h1>
      <p class="mt-1 text-sm text-slate-400">
        You have successfully authenticated. Returning to the client application...
      </p>
    </div>

    <!-- Callback simulation URL box -->
    <div class="p-3.5 rounded-xl bg-slate-900/90 border border-slate-800 text-left">
      <div class="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1">
        OAuth 2.0 / OIDC Callback Target:
      </div>
      <div class="text-xs font-mono text-emerald-400 break-all bg-slate-950/70 p-2 rounded-lg border border-slate-800/70">
        {{ redirectUrl || 'https://example.com/oauth/callback?code=mock_code&state=demo_state' }}
      </div>
    </div>

    <div class="text-xs text-slate-400">
      Redirecting automatically in <span class="font-bold text-white">{{ countdown }}</span> seconds...
    </div>

    <div class="space-y-3 pt-2">
      <button
        type="button"
        @click="handleManualRedirect"
        class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-semibold text-white bg-indigo-600 hover:bg-indigo-500 active:scale-[0.99] shadow-lg shadow-indigo-600/25 transition"
      >
        <span>Redirect Now</span>
        <ExternalLink class="w-4 h-4" />
      </button>

      <button
        type="button"
        @click="emit('restart')"
        class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-medium text-slate-400 hover:text-slate-200 bg-slate-900/50 hover:bg-slate-900 border border-slate-800 transition"
      >
        <RotateCcw class="w-4 h-4" />
        <span>Restart Demo Flow</span>
      </button>
    </div>
  </div>
</template>
