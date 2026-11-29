<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { api, type Session } from '@/api/client'
import { 
  ShieldCheck, 
  Search, 
  Trash2, 
  AlertCircle, 
  Clock, 
  RefreshCw,
  X 
} from 'lucide-vue-next'

const emit = defineEmits<{
  (e: 'toast', message: string, type?: 'success' | 'error'): void
}>()

const sessions = ref<Session[]>([])
const loading = ref(false)
const searchQuery = ref('')
const sessionToRevoke = ref<Session | null>(null)
const revoking = ref(false)

const filteredSessions = computed(() => {
  if (!searchQuery.value) return sessions.value
  const q = searchQuery.value.toLowerCase()
  return sessions.value.filter(s => 
    s.session_id.toLowerCase().includes(q) || 
    s.subject.toLowerCase().includes(q) ||
    (s.client_id && s.client_id.toLowerCase().includes(q))
  )
})

async function fetchSessions() {
  loading.value = true
  try {
    const { data, error } = await api.GET('/sessions')
    if (error) {
      emit('toast', 'Failed to load sessions: ' + error.message, 'error')
    } else if (data) {
      sessions.value = data
    }
  } catch (err: any) {
    emit('toast', 'Error fetching sessions: ' + err.message, 'error')
  } finally {
    loading.value = false
  }
}

async function confirmRevokeSession() {
  if (!sessionToRevoke.value) return
  revoking.value = true
  try {
    const { error } = await api.DELETE('/sessions/{id}', {
      params: { path: { id: sessionToRevoke.value.id } }
    })
    if (error) {
      emit('toast', 'Revoke session error: ' + error.message, 'error')
    } else {
      emit('toast', `Session "${sessionToRevoke.value.session_id}" revoked`, 'success')
      sessionToRevoke.value = null
      await fetchSessions()
    }
  } catch (err: any) {
    emit('toast', 'Error revoking session: ' + err.message, 'error')
  } finally {
    revoking.value = false
  }
}

function formatDate(iso?: string) {
  if (!iso) return '—'
  return new Date(iso).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit'
  })
}

function isExpired(expiresAt?: string) {
  if (!expiresAt) return false
  return new Date(expiresAt).getTime() < Date.now()
}

onMounted(() => {
  fetchSessions()
})
</script>

<template>
  <div class="card">
    <div class="card-header">
      <div class="card-title-group">
        <h3>Active Authenticated Sessions</h3>
        <p>Live user sessions issued by Forrellat IdP and tracked in Crudo</p>
      </div>
      <div class="card-toolbar">
        <div class="search-wrapper">
          <Search class="search-icon w-4 h-4" />
          <input 
            v-model="searchQuery" 
            type="text" 
            placeholder="Search sessions..." 
            class="search-input"
          />
        </div>
        <button class="btn btn-secondary btn-sm" @click="fetchSessions">
          <RefreshCw class="w-3.5 h-3.5" :class="{ 'animate-spin': loading }" /> Refresh
        </button>
      </div>
    </div>

    <!-- Sessions Table -->
    <div class="table-responsive">
      <table class="data-table">
        <thead>
          <tr>
            <th>Session ID</th>
            <th>Subject (User)</th>
            <th>Client ID</th>
            <th>AMR Factors</th>
            <th>Expires At</th>
            <th style="text-align: right;">Action</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in filteredSessions" :key="s.id">
            <td>
              <span class="cell-mono">{{ s.session_id }}</span>
            </td>
            <td>
              <div class="cell-primary">{{ s.subject }}</div>
            </td>
            <td>
              <span class="cell-mono" style="color: #94a3b8;">{{ s.client_id || '—' }}</span>
            </td>
            <td>
              <div class="tag-list">
                <span v-for="factor in s.amr" :key="factor" class="badge badge-info">
                  {{ factor }}
                </span>
                <span v-if="!s.amr || s.amr.length === 0" class="badge badge-neutral">pwd</span>
              </div>
            </td>
            <td>
              <div style="display: flex; align-items: center; gap: 6px;">
                <Clock class="w-3.5 h-3.5 text-slate-500" />
                <span :style="{ color: isExpired(s.expires_at) ? '#f87171' : 'inherit' }">
                  {{ formatDate(s.expires_at) }}
                </span>
                <span v-if="isExpired(s.expires_at)" class="badge badge-danger">Expired</span>
              </div>
            </td>
            <td>
              <div class="cell-actions">
                <button class="btn btn-danger btn-sm" @click="sessionToRevoke = s">
                  <Trash2 class="w-3.5 h-3.5" /> Revoke
                </button>
              </div>
            </td>
          </tr>

          <tr v-if="filteredSessions.length === 0">
            <td colspan="6">
              <div class="empty-state">
                <ShieldCheck class="empty-icon" />
                <h4>No active sessions</h4>
                <p>When users log in via Forrellat IdP and Gauss, their sessions will be listed here.</p>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Revoke Confirm Modal -->
    <div v-if="sessionToRevoke" class="modal-backdrop" @click.self="sessionToRevoke = null">
      <div class="modal-dialog" style="max-width: 440px;">
        <div class="modal-header">
          <h3 style="color: #f87171; display: flex; align-items: center; gap: 8px;">
            <AlertCircle class="w-5 h-5" /> Revoke Session
          </h3>
          <button class="btn-icon" @click="sessionToRevoke = null">
            <X class="w-4 h-4" />
          </button>
        </div>
        <div class="modal-body">
          <p style="font-size: 0.9rem; color: var(--text-secondary);">
            Are you sure you want to terminate session <code style="color: #a5b4fc;">{{ sessionToRevoke.session_id }}</code> for user <strong style="color: var(--text-primary);">{{ sessionToRevoke.subject }}</strong>? The user will be required to re-authenticate.
          </p>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" @click="sessionToRevoke = null">Cancel</button>
          <button type="button" class="btn btn-danger" :disabled="revoking" @click="confirmRevokeSession">
            <span>{{ revoking ? 'Revoking...' : 'Revoke Session' }}</span>
          </button>
        </div>
      </div>
    </div>

  </div>
</template>
