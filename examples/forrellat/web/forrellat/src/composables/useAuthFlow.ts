import { ref, computed } from 'vue'
import { useMutation } from '@tanstack/vue-query'
import { postLoginProof } from '@/api/authClient'
import { getBffBootstrap, getInitialRequiredProofs } from '@/security/bffContext'
import type {
  Proof,
  RequiredProof,
  LoginProofPayload,
  LoginProofResponse,
  AuthError,
} from '@/types/auth'

/**
 * Generic TanStack Query composable for managing POST /login/proof lifecycle.
 * Supports SSR hydration directly from the Go BFF bootstrap data.
 */
export function useAuthFlow() {
  const bootstrap = getBffBootstrap()

  const identId = ref<string | null>(bootstrap?.identId || null)
  const requiredProofs = ref<RequiredProof[]>(getInitialRequiredProofs())
  const redirectUrl = ref<string | null>(bootstrap?.redirect_to || null)
  const error = ref<AuthError | string | null>(null)

  const mutation = useMutation({
    mutationFn: (payload: LoginProofPayload) => postLoginProof(payload),
    onSuccess: (data: LoginProofResponse) => {
      error.value = null
      identId.value = data.identId
      requiredProofs.value = data.required_proofs || []
      if (data.redirect_to) {
        redirectUrl.value = data.redirect_to
      }
    },
    onError: (err: any) => {
      if (err && typeof err === 'object' && 'code' in err) {
        error.value = err as AuthError
      } else {
        error.value = {
          code: 'AUTH_ERROR',
          message: err?.message || 'Authentication failed',
        }
      }
    },
  })

  // Start authentication flow: if SSR already hydrated required proofs, skip the network call
  const startFlow = () => {
    if (requiredProofs.value.length > 0) {
      return
    }

    error.value = null
    mutation.mutate({
      identId: identId.value || undefined,
      proofs: [],
    })
  }

  // Send one or more gathered proofs to the BFF
  const sendProofs = (proofs: Proof[]) => {
    error.value = null
    mutation.mutate({
      identId: identId.value || undefined,
      proofs,
    })
  }

  // Reset state to initial
  const resetFlow = () => {
    identId.value = null
    requiredProofs.value = []
    redirectUrl.value = null
    error.value = null
    startFlow()
  }

  // Normalized error message helper
  const errorMessage = computed(() => {
    if (!error.value) return null
    return typeof error.value === 'string' ? error.value : error.value.message
  })

  return {
    identId,
    requiredProofs,
    redirectUrl,
    error,
    errorMessage,
    isPending: computed(() => mutation.isPending.value),
    isSuccess: computed(() => mutation.isSuccess.value),
    isServerHydrated: computed(() => Boolean(bootstrap?.initialRequiredProofs?.length)),
    startFlow,
    sendProofs,
    resetFlow,
  }
}
