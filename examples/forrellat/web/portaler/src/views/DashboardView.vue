<script setup lang="ts">
import { ref, onMounted } from 'vue'
import { api, type Stats } from '@/api/client'
import { 
  Users, 
  KeyRound, 
  Cpu, 
  ShieldCheck, 
  ArrowUpRight, 
  Plus,
  RefreshCw,
  Server
} from 'lucide-vue-next'

const emit = defineEmits<{
  (e: 'navigate', tab: string): void
}>()

const stats = ref<Stats>({
  users_count: 0,
  clients_count: 0,
  service_users_count: 0,
  sessions_count: 0,
})

const loading = ref(false)

async function loadStats() {
  loading.value = true
  try {
    const { data } = await api.GET('/stats')
    if (data) {
      stats.value = data
    }
  } catch (err) {
    console.error('Failed to load stats', err)
  } finally {
    loading.value = false
  }
}

onMounted(() => {
  loadStats()
})
</script>

<template>
  <div>
    <!-- Metric Cards -->
    <div class="stats-grid">
      <div class="stat-card" @click="emit('navigate', 'users')" style="cursor: pointer;">
        <div class="stat-info">
          <h3>Total Users</h3>
          <div class="stat-number">{{ stats.users_count }}</div>
          <div class="stat-subtext">Interactive human principals</div>
        </div>
        <div class="stat-icon-wrapper">
          <Users class="w-5 h-5" />
        </div>
      </div>

      <div class="stat-card" @click="emit('navigate', 'clients')" style="cursor: pointer;">
        <div class="stat-info">
          <h3>OAuth / OIDC Clients</h3>
          <div class="stat-number">{{ stats.clients_count }}</div>
          <div class="stat-subtext">Registered applications</div>
        </div>
        <div class="stat-icon-wrapper" style="background: rgba(6, 182, 212, 0.15); color: #06b6d4;">
          <KeyRound class="w-5 h-5" />
        </div>
      </div>

      <div class="stat-card" @click="emit('navigate', 'services')" style="cursor: pointer;">
        <div class="stat-info">
          <h3>Service Accounts</h3>
          <div class="stat-number">{{ stats.service_users_count }}</div>
          <div class="stat-subtext">Machine-to-machine agents</div>
        </div>
        <div class="stat-icon-wrapper" style="background: rgba(139, 92, 246, 0.15); color: #8b5cf6;">
          <Cpu class="w-5 h-5" />
        </div>
      </div>

      <div class="stat-card" @click="emit('navigate', 'sessions')" style="cursor: pointer;">
        <div class="stat-info">
          <h3>Active Sessions</h3>
          <div class="stat-number">{{ stats.sessions_count }}</div>
          <div class="stat-subtext">Currently authenticated sessions</div>
        </div>
        <div class="stat-icon-wrapper" style="background: rgba(16, 185, 129, 0.15); color: #10b981;">
          <ShieldCheck class="w-5 h-5" />
        </div>
      </div>
    </div>

    <!-- Quick Actions and System Overview -->
    <div style="display: grid; grid-template-columns: 2fr 1fr; gap: 24px;">
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <h3>Identity Provider Status</h3>
            <p>Forrellat OpenID Connect & Gauss Interaction Engine</p>
          </div>
          <button class="btn btn-secondary btn-sm" @click="loadStats">
            <RefreshCw class="w-3.5 h-3.5" :class="{ 'animate-spin': loading }" /> Refresh
          </button>
        </div>
        <div style="padding: 24px; display: flex; flex-direction: column; gap: 16px;">
          <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border-subtle);">
            <div>
              <div style="font-weight: 600; font-size: 0.9rem;">OIDC Core Engine</div>
              <div style="font-size: 0.78rem; color: var(--text-muted);">RFC 6749, RFC 7517, RFC 7519, RFC 7636 (PKCE)</div>
            </div>
            <span class="badge badge-success">Operational</span>
          </div>

          <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border-subtle);">
            <div>
              <div style="font-weight: 600; font-size: 0.9rem;">Crudo Repository Layer</div>
              <div style="font-size: 0.78rem; color: var(--text-muted);">Zero-overhead persistence for Users, Clients & Sessions</div>
            </div>
            <span class="badge badge-success">Connected</span>
          </div>

          <div style="display: flex; justify-content: space-between; align-items: center; padding-bottom: 12px; border-bottom: 1px solid var(--border-subtle);">
            <div>
              <div style="font-weight: 600; font-size: 0.9rem;">OpenAPI Contract</div>
              <div style="font-size: 0.78rem; color: var(--text-muted);">Strict bi-directional validation (oapi-codegen + openapi-fetch)</div>
            </div>
            <span class="badge badge-info">v1.0.0</span>
          </div>

          <div style="display: flex; justify-content: space-between; align-items: center;">
            <div>
              <div style="font-weight: 600; font-size: 0.9rem;">Zero-API Hydration UI</div>
              <div style="font-size: 0.78rem; color: var(--text-muted);">Gauss adaptive step decider for user login & MFA</div>
            </div>
            <span class="badge badge-success">Ready</span>
          </div>
        </div>
      </div>

      <!-- Quick Shortcuts -->
      <div class="card">
        <div class="card-header">
          <div class="card-title-group">
            <h3>Quick Actions</h3>
            <p>Direct administrative tasks</p>
          </div>
        </div>
        <div style="padding: 20px; display: flex; flex-direction: column; gap: 12px;">
          <button class="btn btn-secondary" style="justify-content: flex-start;" @click="emit('navigate', 'users')">
            <Plus class="w-4 h-4 text-indigo-400" /> Create Interactive User
          </button>
          <button class="btn btn-secondary" style="justify-content: flex-start;" @click="emit('navigate', 'clients')">
            <KeyRound class="w-4 h-4 text-cyan-400" /> Register OAuth Client
          </button>
          <button class="btn btn-secondary" style="justify-content: flex-start;" @click="emit('navigate', 'services')">
            <Cpu class="w-4 h-4 text-purple-400" /> Add Machine Account
          </button>
          <button class="btn btn-secondary" style="justify-content: flex-start;" @click="emit('navigate', 'sessions')">
            <ShieldCheck class="w-4 h-4 text-emerald-400" /> Inspect Active Sessions
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
