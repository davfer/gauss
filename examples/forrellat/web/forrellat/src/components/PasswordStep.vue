<script setup lang="ts">
import { ref, computed } from 'vue'
import type { ProofStepProps, Proof, ProofOptions } from '@/types/auth'
import { Lock, Eye, EyeOff, ArrowRight } from '@lucide/vue'

export interface PasswordOptions extends ProofOptions {
  showForgotLink?: boolean
  allowSwitchUser?: boolean
  minLength?: number
  placeholder?: string
}

const defaultPasswordOptions: Required<PasswordOptions> = {
  showForgotLink: true,
  allowSwitchUser: true,
  minLength: 4,
  placeholder: 'Enter password (e.g. demo123)',
}

const props = defineProps<ProofStepProps<PasswordOptions>>()

const emit = defineEmits<{
  (e: 'proof', proof: Proof): void
  (e: 'on-proof', proof: Proof): void
}>()

const resolvedOptions = computed<Required<PasswordOptions>>(() => ({
  ...defaultPasswordOptions,
  ...props.requiredProof.options,
  ...props.options,
}))

const passwordInput = ref('')
const showPassword = ref(false)

const activeUser = computed(() => props.requiredProof.user || 'User')

const emitProof = (proof: Proof) => {
  emit('proof', proof)
  emit('on-proof', proof)
}

const handleSubmit = () => {
  if (!passwordInput.value) return

  emitProof({
    proofId: props.proofId,
    type: props.requiredProof.type || 'password',
    user: props.requiredProof.user || '',
    pass: passwordInput.value,
  })
}

// Switch back to username input by requesting a username/userpass proof
const switchUser = () => {
  emitProof({
    proofId: props.proofId,
    type: 'username',
    user: '',
  })
}
</script>

<template>
  <div class="space-y-6">
    <!-- User identity card preview -->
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
        v-if="resolvedOptions.allowSwitchUser"
        type="button"
        @click="switchUser"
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
        Authenticate with your account credentials.
      </p>
    </div>

    <form @submit.prevent="handleSubmit" class="space-y-4">
      <div class="space-y-1.5">
        <div class="flex items-center justify-between">
          <label for="standalone-password-input" class="block text-xs font-semibold uppercase tracking-wider text-slate-300">
            Password
          </label>
          <a
            v-if="resolvedOptions.showForgotLink"
            href="#"
            class="text-xs text-indigo-400 hover:text-indigo-300 hover:underline"
          >
            Forgot password?
          </a>
        </div>
        <div class="relative">
          <div class="absolute inset-y-0 left-0 pl-3.5 flex items-center pointer-events-none text-slate-500">
            <Lock class="w-4 h-4" />
          </div>
          <input
            id="standalone-password-input"
            v-model="passwordInput"
            :type="showPassword ? 'text' : 'password'"
            autocomplete="current-password"
            required
            :placeholder="resolvedOptions.placeholder"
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
        :disabled="isPending || passwordInput.length < resolvedOptions.minLength"
        class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-semibold text-white bg-indigo-600 hover:bg-indigo-500 active:scale-[0.99] disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-indigo-600/25 transition"
      >
        <span v-if="isPending" class="inline-block w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"></span>
        <span v-else>Sign In</span>
        <ArrowRight class="w-4 h-4" />
      </button>
    </form>
  </div>
</template>
