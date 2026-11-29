<script setup lang="ts">
import { ref, computed } from 'vue'
import type { ProofStepProps, Proof, ProofOptions } from '@/types/auth'
import { Mail, Lock, Eye, EyeOff, ArrowRight, Sparkles, Fingerprint } from '@lucide/vue'

export interface UserPassOptions extends ProofOptions {
  allowPasskey?: boolean
  showForgotLink?: boolean
}

const defaultUserPassOptions: Required<UserPassOptions> = {
  allowPasskey: true,
  showForgotLink: true,
}

const props = defineProps<ProofStepProps<UserPassOptions>>()

const emit = defineEmits<{
  (e: 'proof', proof: Proof): void
  (e: 'on-proof', proof: Proof): void
}>()

const resolvedOptions = computed<Required<UserPassOptions>>(() => ({
  ...defaultUserPassOptions,
  ...props.requiredProof.options,
  ...props.options,
}))

// State
const usernameInput = ref('')
const passwordInput = ref('')
const showPassword = ref(false)

// Determine whether we are asking for username or password
const hasUser = computed(() => Boolean(props.requiredProof.user))
const activeUser = computed(() => props.requiredProof.user || usernameInput.value)

const emitProof = (proof: Proof) => {
  emit('proof', proof)
  emit('on-proof', proof)
}

const handleSubmit = () => {
  if (!hasUser.value) {
    if (!usernameInput.value.trim()) return
    emitProof({
      proofId: props.proofId,
      type: 'userpass',
      user: usernameInput.value.trim(),
    })
  } else {
    if (!passwordInput.value) return
    emitProof({
      proofId: props.proofId,
      type: 'userpass',
      user: activeUser.value,
      pass: passwordInput.value,
    })
  }
}

// Quick demo preset helpers
const selectPreset = (user: string) => {
  usernameInput.value = user
  emitProof({
    proofId: props.proofId,
    type: 'userpass',
    user,
  })
}

const requestPasskey = () => {
  emitProof({
    proofId: props.proofId,
    type: 'passkey',
    user: activeUser.value || undefined,
  })
}
</script>

<template>
  <div class="space-y-6">
    <!-- Identifier Mode -->
    <div v-if="!hasUser" class="space-y-6">
      <div>
        <h1 class="text-2xl font-bold tracking-tight text-white sm:text-3xl">
          Sign in to your account
        </h1>
        <p class="mt-2 text-sm text-slate-400">
          Enter your credentials to continue.
        </p>
      </div>

      <!-- Quick presets -->
      <div class="p-3 rounded-xl bg-indigo-950/40 border border-indigo-500/20 text-xs text-slate-300">
        <div class="flex items-center gap-1.5 font-semibold text-indigo-300 mb-2">
          <Sparkles class="w-3.5 h-3.5" />
          <span>Quick Test Presets:</span>
        </div>
        <div class="flex flex-wrap gap-2">
          <button
            type="button"
            @click="selectPreset('alice@example.com')"
            class="px-2.5 py-1 rounded-lg bg-indigo-900/50 hover:bg-indigo-800/60 border border-indigo-700/50 text-indigo-200 transition-colors text-xs font-medium"
          >
            Alice (Password + MFA)
          </button>
          <button
            type="button"
            @click="selectPreset('bob.passkey@example.com')"
            class="px-2.5 py-1 rounded-lg bg-violet-900/50 hover:bg-violet-800/60 border border-violet-700/50 text-violet-200 transition-colors text-xs font-medium"
          >
            Bob (Passkey)
          </button>
          <button
            type="button"
            @click="selectPreset('carol.nomfa@example.com')"
            class="px-2.5 py-1 rounded-lg bg-emerald-900/40 hover:bg-emerald-800/50 border border-emerald-700/40 text-emerald-200 transition-colors text-xs font-medium"
          >
            Carol (Direct)
          </button>
        </div>
      </div>

      <form @submit.prevent="handleSubmit" class="space-y-4">
        <div class="space-y-1.5">
          <label for="user-input" class="block text-xs font-semibold uppercase tracking-wider text-slate-300">
            Email or Username
          </label>
          <div class="relative">
            <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-500">
              <Mail class="w-4 h-4" />
            </div>
            <input
              id="user-input"
              v-model="usernameInput"
              type="text"
              autocomplete="username"
              required
              placeholder="name@company.com or username"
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

    <!-- Password Mode (user already specified in requiredProof) -->
    <div v-else class="space-y-6">
      <div class="flex items-center justify-between p-3 rounded-2xl bg-slate-900/60 border border-slate-800">
        <div class="flex items-center gap-3">
          <img
            :src="`https://api.dicebear.com/7.x/bottts/svg?seed=${activeUser}`"
            alt="Avatar"
            class="w-10 h-10 rounded-full ring-2 ring-indigo-500/30 bg-slate-800"
          />
          <div class="flex flex-col">
            <span class="text-sm font-semibold text-white">
              {{ activeUser.split('@')[0] }}
            </span>
            <span class="text-xs text-slate-400 font-mono truncate max-w-[200px]">
              {{ activeUser }}
            </span>
          </div>
        </div>
        <button
          type="button"
          @click="emitProof({ proofId: props.proofId, type: 'userpass', user: '' })"
          class="text-xs font-medium text-indigo-400 hover:text-indigo-300 hover:underline px-2 py-1"
        >
          Change
        </button>
      </div>

      <div>
        <h1 class="text-2xl font-bold tracking-tight text-white">
          Enter your password
        </h1>
        <p class="mt-1 text-sm text-slate-400">
          Provide your primary credential proof.
        </p>
      </div>

      <form @submit.prevent="handleSubmit" class="space-y-4">
        <div class="space-y-1.5">
          <div class="flex items-center justify-between">
            <label for="password-input" class="block text-xs font-semibold uppercase tracking-wider text-slate-300">
              Password
            </label>
            <a v-if="resolvedOptions.showForgotLink" href="#" class="text-xs text-indigo-400 hover:text-indigo-300 hover:underline">
              Forgot password?
            </a>
          </div>
          <div class="relative">
            <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-500">
              <Lock class="w-4 h-4" />
            </div>
            <input
              id="password-input"
              v-model="passwordInput"
              :type="showPassword ? 'text' : 'password'"
              autocomplete="current-password"
              required
              placeholder="Enter password (e.g. demo123)"
              class="block w-full rounded-xl pl-10 pr-11 py-3 text-sm text-white placeholder-slate-500 bg-slate-900/80 border border-slate-700/80 focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none transition"
            />
            <button
              type="button"
              @click="showPassword = !showPassword"
              class="absolute inset-y-0 right-0 pr-3.5 flex items-center text-slate-400 hover:text-slate-200"
              tabindex="-1"
            >
              <EyeOff v-if="showPassword" class="w-4 h-4" />
              <Eye v-else class="w-4 h-4" />
            </button>
          </div>
        </div>

        <button
          type="submit"
          :disabled="isPending || !passwordInput"
          class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-semibold text-white bg-indigo-600 hover:bg-indigo-500 active:scale-[0.99] disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-indigo-600/25 transition"
        >
          <span v-if="isPending" class="inline-block w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"></span>
          <span v-else>Sign In</span>
          <ArrowRight class="w-4 h-4" />
        </button>
      </form>
    </div>
  </div>
</template>
