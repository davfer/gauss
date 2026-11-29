<script setup lang="ts">
import { ref, computed } from 'vue'
import type { ProofStepProps, Proof, ProofOptions } from '@/types/auth'
import { Mail, ArrowRight, Sparkles, Fingerprint, Globe } from '@lucide/vue'

export interface QuickPreset {
  label: string
  value: string
  note?: string
}

export interface UsernameOptions extends ProofOptions {
  placeholder?: string
  allowPasskey?: boolean
  allowFederationHint?: boolean
  quickPresets?: QuickPreset[]
}

const defaultUsernameOptions: Required<UsernameOptions> = {
  placeholder: 'name@company.com or username',
  allowPasskey: true,
  allowFederationHint: true,
  quickPresets: [
    { label: 'Alice (Internal)', value: 'alice@example.com', note: 'Password + MFA' },
    { label: 'Alex (Enterprise SSO)', value: 'alex@corp.com', note: 'Federated SSO redirect' },
    { label: 'Bob (Passkey)', value: 'bob.passkey@example.com', note: 'WebAuthn' },
  ],
}

const props = defineProps<ProofStepProps<UsernameOptions>>()

const emit = defineEmits<{
  (e: 'proof', proof: Proof): void
  (e: 'on-proof', proof: Proof): void
}>()

const resolvedOptions = computed<Required<UsernameOptions>>(() => ({
  ...defaultUsernameOptions,
  ...props.requiredProof.options,
  ...props.options,
}))

const usernameInput = ref(props.requiredProof.user || '')

const emitProof = (proof: Proof) => {
  emit('proof', proof)
  emit('on-proof', proof)
}

const handleSubmit = () => {
  const user = usernameInput.value.trim()
  if (!user) return

  emitProof({
    proofId: props.proofId,
    type: props.requiredProof.type || 'username',
    user,
  })
}

const selectPreset = (user: string) => {
  usernameInput.value = user
  emitProof({
    proofId: props.proofId,
    type: props.requiredProof.type || 'username',
    user,
  })
}

const requestPasskey = () => {
  emitProof({
    proofId: props.proofId,
    type: 'passkey',
    user: usernameInput.value.trim() || undefined,
  })
}
</script>

<template>
  <div class="space-y-6">
    <div>
      <h1 class="text-2xl font-bold tracking-tight text-white sm:text-3xl">
        Sign in to your account
      </h1>
      <p class="mt-2 text-sm text-slate-400">
        Enter your identifier to determine authentication routing or enterprise SSO.
      </p>
    </div>

    <!-- Quick test presets -->
    <div class="p-3 rounded-xl bg-indigo-950/40 border border-indigo-500/20 text-xs text-slate-300">
      <div class="flex items-center gap-1.5 font-semibold text-indigo-300 mb-2">
        <Sparkles class="w-3.5 h-3.5" />
        <span>Routing & Federation Presets:</span>
      </div>
      <div class="flex flex-wrap gap-2">
        <button
          v-for="preset in resolvedOptions.quickPresets"
          :key="preset.value"
          type="button"
          @click="selectPreset(preset.value)"
          class="px-2.5 py-1 rounded-lg bg-indigo-900/50 hover:bg-indigo-800/60 border border-indigo-700/50 text-indigo-200 transition-colors text-xs font-medium"
          :title="preset.note"
        >
          {{ preset.label }}
        </button>
      </div>
    </div>

    <form @submit.prevent="handleSubmit" class="space-y-4">
      <div class="space-y-1.5">
        <div class="flex items-center justify-between">
          <label for="username-input" class="block text-xs font-semibold uppercase tracking-wider text-slate-300">
            Username or Email
          </label>
          <span v-if="resolvedOptions.allowFederationHint" class="flex items-center gap-1 text-[11px] text-slate-400">
            <Globe class="w-3 h-3 text-indigo-400" />
            <span>SAML / OIDC SSO enabled</span>
          </span>
        </div>
        <div class="relative">
          <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-500">
            <Mail class="w-4 h-4" />
          </div>
          <input
            id="username-input"
            v-model="usernameInput"
            type="text"
            autocomplete="username"
            required
            :placeholder="resolvedOptions.placeholder"
            class="block w-full rounded-xl pl-10 pr-4 py-3 text-sm text-white placeholder-slate-500 bg-slate-900/80 border border-slate-700/80 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none transition"
          />
        </div>
      </div>

      <button
        type="submit"
        :disabled="isPending || !usernameInput.trim()"
        class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-semibold text-white bg-indigo-600 hover:bg-indigo-500 active:scale-[0.99] disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-indigo-600/25 transition"
      >
        <span v-if="isPending" class="inline-block w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"></span>
        <span v-else>Continue</span>
        <ArrowRight class="w-4 h-4" />
      </button>
    </form>

    <div v-if="resolvedOptions.allowPasskey" class="relative my-6">
      <div class="absolute inset-0 flex items-center">
        <div class="w-full border-t border-slate-800"></div>
      </div>
      <div class="relative flex justify-center text-xs uppercase">
        <span class="bg-slate-900/90 px-3 text-slate-500 font-medium tracking-wider">Or</span>
      </div>
    </div>

    <button
      v-if="resolvedOptions.allowPasskey"
      type="button"
      @click="requestPasskey"
      class="w-full flex items-center justify-center gap-2.5 py-3 px-4 rounded-xl text-sm font-medium text-slate-200 bg-slate-900/90 hover:bg-slate-800/90 border border-slate-700/70 shadow-sm transition"
    >
      <Fingerprint class="w-4 h-4 text-violet-400" />
      <span>Sign in with a Passkey</span>
    </button>
  </div>
</template>
