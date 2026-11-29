<script setup lang="ts">
import { ref } from 'vue'
import type { ProofStepProps, Proof } from '@/types/auth'
import { Fingerprint, KeyRound } from '@lucide/vue'

const props = defineProps<ProofStepProps>()

const emit = defineEmits<{
  (e: 'proof', proof: Proof): void
  (e: 'on-proof', proof: Proof): void
}>()

const isPrompting = ref(false)

const emitProof = (proof: Proof) => {
  emit('proof', proof)
  emit('on-proof', proof)
}

const triggerPasskeyCeremony = () => {
  isPrompting.value = true
  setTimeout(() => {
    isPrompting.value = false
    emitProof({
      proofId: props.proofId,
      type: 'passkey',
      user: props.requiredProof.user,
      assertion: { clientDataJSON: 'mock_assertion_data' },
    })
  }, 1000)
}

const fallbackToUserpass = () => {
  emitProof({
    proofId: props.proofId,
    type: 'userpass',
    user: props.requiredProof.user || '',
  })
}
</script>

<template>
  <div class="space-y-6 text-center">
    <div class="relative inline-flex items-center justify-center">
      <div class="absolute -inset-4 rounded-full bg-violet-500/20 blur-xl animate-pulse-slow"></div>
      <div class="relative p-5 rounded-3xl bg-slate-900 border border-violet-500/30 text-violet-400 shadow-xl shadow-violet-500/10">
        <Fingerprint class="w-12 h-12 animate-pulse" />
      </div>
    </div>

    <div>
      <h1 class="text-2xl font-bold tracking-tight text-white">
        Use your Passkey
      </h1>
      <p class="mt-1 text-sm text-slate-400 max-w-sm mx-auto">
        Touch your fingerprint sensor, look at the camera, or insert your security key.
      </p>
    </div>

    <div v-if="requiredProof.user" class="inline-flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-xs text-slate-300">
      <span class="w-2 h-2 rounded-full bg-emerald-400"></span>
      <span>Proof target: <strong>{{ requiredProof.user }}</strong></span>
    </div>

    <div class="space-y-3 pt-2">
      <button
        type="button"
        @click="triggerPasskeyCeremony"
        :disabled="isPending || isPrompting"
        class="w-full flex items-center justify-center gap-2 py-3.5 px-4 rounded-xl text-sm font-semibold text-white bg-violet-600 hover:bg-violet-500 active:scale-[0.99] disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-violet-600/25 transition"
      >
        <span v-if="isPrompting || isPending" class="inline-block w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"></span>
        <span v-else>Verify Passkey Proof</span>
      </button>

      <button
        type="button"
        @click="fallbackToUserpass"
        class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-medium text-slate-300 bg-slate-900 hover:bg-slate-800 border border-slate-800 transition"
      >
        <KeyRound class="w-4 h-4 text-slate-400" />
        <span>Use password instead</span>
      </button>
    </div>
  </div>
</template>
