<script setup lang="ts">
import { computed, onMounted } from 'vue'
import { useAuthFlow } from '@/composables/useAuthFlow'
import type { Proof, ClientInfo } from '@/types/auth'

import ClientBadge from '@/components/ClientBadge.vue'
import UsernameStep from '@/components/UsernameStep.vue'
import PasswordStep from '@/components/PasswordStep.vue'
import UserPassStep from '@/components/UserPassStep.vue'
import MfaTotpStep from '@/components/MfaTotpStep.vue'
import PasskeyStep from '@/components/PasskeyStep.vue'
import SuccessRedirectStep from '@/components/SuccessRedirectStep.vue'

import { Shield, Lock, AlertCircle, Cpu, Fingerprint, ShieldCheck } from '@lucide/vue'
import { getBffBootstrap, getCsrfToken } from '@/security/bffContext'

// Decoupled TanStack Query proof lifecycle client
const {
  identId,
  requiredProofs,
  redirectUrl,
  error,
  errorMessage,
  isPending,
  startFlow,
  sendProofs,
  resetFlow,
} = useAuthFlow()

// Map proof types to their dedicated Vue components
// Each component implements the exact same signature: ProofStepProps and @on-proof / @proof
const proofComponents: Record<string, any> = {
  username: UsernameStep,
  identifier: UsernameStep,
  password: PasswordStep,
  userpass: UserPassStep,
  mfa: MfaTotpStep,
  passkey: PasskeyStep,
}

// Current required proof presented by the BFF
const currentRequiredProof = computed(() => {
  return requiredProofs.value.length > 0 ? requiredProofs.value[0] : null
})

// Dynamically resolve component for the current required proof
const activeComponent = computed(() => {
  if (!currentRequiredProof.value) return null
  return proofComponents[currentRequiredProof.value.type] || UserPassStep
})

// Authentication is complete when we have an identId and no remaining required_proofs
const isComplete = computed(() => {
  return Boolean(identId.value && requiredProofs.value.length === 0)
})

// Uniform event handler: gathers proof from any step component and submits to BFF
const handleProofCollected = (proof: Proof) => {
  sendProofs([proof])
}

onMounted(() => {
  // Begin the proof sequence on initial load (skipped if SSR already hydrated state)
  startFlow()
})

const bootstrap = getBffBootstrap()

const clientInfo: ClientInfo = bootstrap?.client || {
  clientId: 'client_cloud_console',
  clientName: 'Forrellat Identity Hub',
  logoUrl: 'https://images.unsplash.com/photo-1618005182384-a83a8bd57fbe?w=100&auto=format&fit=crop&q=60',
  policyUri: 'https://example.com/privacy',
  tosUri: 'https://example.com/terms',
  verified: true,
}
</script>

<template>
  <div class="relative min-h-screen w-full flex flex-col justify-between items-center px-4 py-8 sm:px-6 lg:px-8 overflow-hidden bg-slate-950 text-slate-100">
    <!-- Ambient glowing gradients -->
    <div class="absolute -top-40 -left-40 w-96 h-96 bg-indigo-600/20 rounded-full blur-3xl pointer-events-none animate-pulse-slow"></div>
    <div class="absolute top-1/2 -right-40 w-96 h-96 bg-violet-600/15 rounded-full blur-3xl pointer-events-none"></div>
    <div class="absolute -bottom-40 left-1/3 w-96 h-96 bg-fuchsia-600/10 rounded-full blur-3xl pointer-events-none animate-pulse-slow"></div>

    <!-- Header / Brand logo -->
    <header class="w-full max-w-md flex items-center justify-between z-10">
      <div class="flex items-center gap-2.5">
        <div class="w-8 h-8 rounded-xl bg-gradient-to-tr from-indigo-500 to-violet-600 flex items-center justify-center shadow-lg shadow-indigo-500/20 ring-1 ring-white/20">
          <Shield class="w-4 h-4 text-white" />
        </div>
        <div class="flex flex-col">
          <span class="text-sm font-bold tracking-tight text-white flex items-center gap-1.5">
            gorfc <span class="text-indigo-400 font-mono text-xs font-normal">gauss</span>
          </span>
          <span class="text-[10px] text-slate-400 font-mono tracking-wide">POST /api/proof</span>
        </div>
      </div>

      <div class="flex items-center gap-1.5 text-xs text-slate-400 bg-slate-900/60 px-2.5 py-1 rounded-full border border-slate-800 backdrop-blur-sm">
        <Lock class="w-3 h-3 text-emerald-400" />
        <span class="font-mono text-[11px]">CSRF & HttpOnly</span>
      </div>
    </header>

    <!-- Main Card Container -->
    <main class="w-full max-w-md my-auto z-10 py-6">
      <div class="glass-panel rounded-3xl shadow-2xl p-6 sm:p-8 space-y-6 transition-all duration-300 ring-1 ring-white/10">
        <!-- Requesting Client Banner -->
        <ClientBadge
          v-if="!isComplete"
          :client="clientInfo"
        />

        <!-- Live Proof Session & GUID Inspector -->
        <div
          v-if="identId || currentRequiredProof"
          class="flex flex-col gap-1 p-2.5 rounded-xl bg-slate-950/80 border border-slate-800/90 text-[11px] font-mono"
        >
          <div class="flex items-center justify-between text-slate-400">
            <span class="flex items-center gap-1">
              <Cpu class="w-3 h-3 text-indigo-400" />
              <span>identId:</span>
            </span>
            <span class="text-indigo-300 font-semibold truncate max-w-[200px]">
              {{ identId || 'initializing...' }}
            </span>
          </div>

          <div v-if="currentRequiredProof" class="flex items-center justify-between text-slate-400 border-t border-slate-900 pt-1">
            <span class="flex items-center gap-1">
              <Fingerprint class="w-3 h-3 text-emerald-400" />
              <span>proofId:</span>
            </span>
            <span class="text-emerald-300 font-semibold truncate max-w-[200px]">
              {{ currentRequiredProof.proofId }} ({{ currentRequiredProof.type }})
            </span>
          </div>

          <div class="flex items-center justify-between text-slate-400 border-t border-slate-900 pt-1">
            <span class="flex items-center gap-1">
              <ShieldCheck class="w-3 h-3 text-cyan-400" />
              <span>csrf:</span>
            </span>
            <span class="text-cyan-300 font-semibold truncate max-w-[200px]">
              {{ getCsrfToken().slice(0, 18) }}...
            </span>
          </div>
        </div>

        <!-- Global Error Alert -->
        <div
          v-if="errorMessage"
          class="flex items-start gap-3 p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs animate-shake"
        >
          <AlertCircle class="w-4 h-4 text-rose-400 flex-shrink-0 mt-0.5" />
          <div class="flex-1 leading-relaxed">
            {{ errorMessage }}
          </div>
        </div>

        <!-- Initial loading state while waiting for the first required proof -->
        <div v-if="!isComplete && !currentRequiredProof && isPending" class="p-8 text-center space-y-3">
          <div class="inline-block w-8 h-8 border-2 border-indigo-500/30 border-t-indigo-500 rounded-full animate-spin"></div>
          <p class="text-xs text-slate-400">Requesting initial authentication proofs from BFF...</p>
        </div>

        <!-- Dynamic Step Component: Uniform Signature -->
        <Transition name="fade-slide" mode="out-in">
          <!-- When all required proofs are completed -->
          <SuccessRedirectStep
            v-if="isComplete"
            :redirect-url="redirectUrl"
            @restart="resetFlow"
          />

          <!-- Uniform component receiving standard props and emitting @on-proof / @proof -->
          <component
            :is="activeComponent"
            v-else-if="currentRequiredProof"
            :key="currentRequiredProof.proofId"
            :proof-id="currentRequiredProof.proofId"
            :required-proof="currentRequiredProof"
            :options="currentRequiredProof.options"
            :is-pending="isPending"
            :error="error"
            @proof="handleProofCollected"
            @on-proof="handleProofCollected"
          />
        </Transition>
      </div>
    </main>

    <!-- Footer / Spec Notes -->
    <footer class="w-full max-w-md flex flex-col items-center gap-2 z-10 text-xs text-slate-500">
      <div class="flex items-center gap-3 font-mono text-[11px]">
        <span>POST /api/proof</span>
        <span class="text-slate-700">•</span>
        <span>Uniform Proof Protocol</span>
        <span class="text-slate-700">•</span>
        <span>RFC 6749</span>
      </div>
      <div class="text-[11px] text-slate-600">
        Powered by <a href="https://github.com/davfer/gorfc" target="_blank" class="hover:text-slate-400 underline">gorfc</a>
      </div>
    </footer>
  </div>
</template>

<style scoped>
.fade-slide-enter-active,
.fade-slide-leave-active {
  transition: all 0.2s cubic-bezier(0.16, 1, 0.3, 1);
}

.fade-slide-enter-from {
  opacity: 0;
  transform: translateY(8px);
}

.fade-slide-leave-to {
  opacity: 0;
  transform: translateY(-8px);
}
</style>
