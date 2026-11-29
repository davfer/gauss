<script setup lang="ts">
import { ref, computed, watch } from 'vue'
import type { ProofStepProps, Proof, ProofOptions } from '@/types/auth'
import { ShieldCheck, ArrowRight } from '@lucide/vue'

/**
 * Component-specific options extending the base ProofOptions.
 */
export interface MfaOptions extends ProofOptions {
  length?: number
  inputType?: 'numeric' | 'alpha' | 'alphanumeric'
}

// Default options defined locally by this component
const defaultMfaOptions: Required<MfaOptions> = {
  length: 6,
  inputType: 'numeric',
}

const props = defineProps<ProofStepProps<MfaOptions>>()

const emit = defineEmits<{
  (e: 'proof', proof: Proof): void
  (e: 'on-proof', proof: Proof): void
}>()

// Merge component defaults with props / server options
const resolvedOptions = computed<Required<MfaOptions>>(() => ({
  ...defaultMfaOptions,
  ...props.requiredProof.options,
  ...props.options,
}))

const digits = ref<string[]>(Array(resolvedOptions.value.length).fill(''))

watch(
  () => resolvedOptions.value.length,
  (newLen) => {
    digits.value = Array(newLen).fill('')
  }
)

const isComplete = computed(() => {
  return (
    digits.value.length === resolvedOptions.value.length &&
    digits.value.every((d) => d.length === 1)
  )
})

const emitProof = (code: string) => {
  const proof: Proof = {
    proofId: props.proofId,
    type: 'mfa',
    user: code, // e.g. "123456"
  }
  emit('proof', proof)
  emit('on-proof', proof)
}

const handleInput = (index: number, event: Event) => {
  const input = event.target as HTMLInputElement
  let val = input.value.slice(-1)

  if (resolvedOptions.value.inputType === 'numeric' && !/^\d$/.test(val)) {
    val = ''
  } else if (resolvedOptions.value.inputType === 'alpha' && !/^[a-zA-Z]$/.test(val)) {
    val = ''
  }

  digits.value[index] = val

  // Auto focus next input
  if (val && index < resolvedOptions.value.length - 1) {
    const nextInput = document.getElementById(`mfa-input-${index + 1}`)
    nextInput?.focus()
  }

  if (isComplete.value) {
    emitProof(digits.value.join(''))
  }
}

const handleKeyDown = (index: number, event: KeyboardEvent) => {
  if (event.key === 'Backspace' && !digits.value[index] && index > 0) {
    const prevInput = document.getElementById(`mfa-input-${index - 1}`)
    prevInput?.focus()
  }
}

const handlePaste = (event: ClipboardEvent) => {
  const pasteData = event.clipboardData?.getData('text').trim() || ''
  const len = resolvedOptions.value.length
  const regex =
    resolvedOptions.value.inputType === 'numeric'
      ? new RegExp(`^\\d{${len}}$`)
      : new RegExp(`^.{${len}}$`)

  if (regex.test(pasteData)) {
    event.preventDefault()
    for (let i = 0; i < len; i++) {
      digits.value[i] = pasteData[i]
    }
    emitProof(pasteData)
  }
}

const handleSubmit = () => {
  if (!isComplete.value) return
  emitProof(digits.value.join(''))
}
</script>

<template>
  <div class="space-y-6">
    <div class="text-center sm:text-left">
      <div class="inline-flex p-3 rounded-2xl bg-indigo-500/10 text-indigo-400 border border-indigo-500/20 mb-3">
        <ShieldCheck class="w-6 h-6" />
      </div>
      <h1 class="text-2xl font-bold tracking-tight text-white">
        Two-Factor Authentication
      </h1>
      <p class="mt-1 text-sm text-slate-400">
        Enter the {{ resolvedOptions.length }}-digit verification code from your authenticator app
        (format: <span class="font-mono text-indigo-300">{{ resolvedOptions.inputType }}</span>, demo: <strong class="text-indigo-400 font-mono">123456</strong>).
      </p>
    </div>

    <form @submit.prevent="handleSubmit" class="space-y-6">
      <div class="flex justify-center sm:justify-start gap-2 max-w-sm mx-auto sm:mx-0">
        <input
          v-for="(_, index) in digits"
          :key="index"
          :id="`mfa-input-${index}`"
          :value="digits[index]"
          type="text"
          :inputmode="resolvedOptions.inputType === 'numeric' ? 'numeric' : 'text'"
          :pattern="resolvedOptions.inputType === 'numeric' ? '[0-9]*' : undefined"
          maxlength="1"
          autocomplete="one-time-code"
          @input="handleInput(index, $event)"
          @keydown="handleKeyDown(index, $event)"
          @paste="handlePaste"
          class="w-12 h-14 text-center text-xl font-mono font-bold text-white bg-slate-900/90 border border-slate-700/80 rounded-xl focus:border-indigo-500 focus:ring-2 focus:ring-indigo-500/20 focus:outline-none transition"
        />
      </div>

      <button
        type="submit"
        :disabled="isPending || !isComplete"
        class="w-full flex items-center justify-center gap-2 py-3 px-4 rounded-xl text-sm font-semibold text-white bg-indigo-600 hover:bg-indigo-500 active:scale-[0.99] disabled:opacity-50 disabled:cursor-not-allowed shadow-lg shadow-indigo-600/25 transition"
      >
        <span v-if="isPending" class="inline-block w-4 h-4 border-2 border-white/30 border-t-white rounded-full animate-spin"></span>
        <span v-else>Verify Proof</span>
        <ArrowRight class="w-4 h-4" />
      </button>
    </form>
  </div>
</template>
