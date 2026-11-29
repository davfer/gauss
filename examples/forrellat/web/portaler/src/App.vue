<script setup lang="ts">
import { ref } from 'vue'
import { 
  LayoutDashboard, 
  Users, 
  KeyRound, 
  Cpu, 
  ShieldCheck, 
  ExternalLink,
  CheckCircle2,
  AlertTriangle
} from 'lucide-vue-next'

import DashboardView from '@/views/DashboardView.vue'
import UsersView from '@/views/UsersView.vue'
import ClientsView from '@/views/ClientsView.vue'
import ServiceUsersView from '@/views/ServiceUsersView.vue'
import SessionsView from '@/views/SessionsView.vue'

type Tab = 'dashboard' | 'users' | 'clients' | 'services' | 'sessions'
const currentTab = ref<Tab>('dashboard')

// Toasts
interface Toast {
  id: number
  message: string
  type: 'success' | 'error'
}
const toasts = ref<Toast[]>([])
let toastCounter = 0

function showToast(message: string, type: 'success' | 'error' = 'success') {
  const id = ++toastCounter
  toasts.value.push({ id, message, type })
  setTimeout(() => {
    toasts.value = toasts.value.filter(t => t.id !== id)
  }, 4000)
}

const navItems = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'users', label: 'Users', icon: Users },
  { id: 'clients', label: 'OAuth Clients', icon: KeyRound },
  { id: 'services', label: 'Service Accounts', icon: Cpu },
  { id: 'sessions', label: 'Active Sessions', icon: ShieldCheck },
]

function getTabTitle(tab: Tab) {
  switch (tab) {
    case 'dashboard': return 'Dashboard Overview'
    case 'users': return 'User Management'
    case 'clients': return 'OAuth 2.0 & OIDC Clients'
    case 'services': return 'Service Accounts (M2M)'
    case 'sessions': return 'Session Inspection'
  }
}
</script>

<template>
  <div class="app-container">
    <!-- Sidebar -->
    <aside class="sidebar">
      <div class="sidebar-header">
        <div class="brand-logo">
          <KeyRound class="w-5 h-5" />
        </div>
        <div class="brand-info">
          <h1>Portaler</h1>
          <span>Forrellat Admin</span>
        </div>
      </div>

      <nav class="nav-group">
        <div class="nav-label">Navigation</div>
        <div 
          v-for="item in navItems" 
          :key="item.id"
          class="nav-item"
          :class="{ active: currentTab === item.id }"
          @click="currentTab = item.id as Tab"
        >
          <component :is="item.icon" class="w-4 h-4" />
          <span>{{ item.label }}</span>
        </div>
      </nav>

      <div class="sidebar-footer">
        <div class="status-indicator">
          <div class="status-dot"></div>
          <span>OpenAPI v1.0.0</span>
        </div>
        <a href="http://localhost:8080" target="_blank" rel="noopener" class="btn-icon" title="Open Forrellat IdP">
          <ExternalLink class="w-3.5 h-3.5" />
        </a>
      </div>
    </aside>

    <!-- Main Content Area -->
    <main class="main-area">
      <header class="top-bar">
        <div class="top-title">
          <h2>{{ getTabTitle(currentTab) }}</h2>
        </div>
        <div class="top-actions">
          <span class="badge badge-success" style="padding: 5px 12px;">
            Crudo Persistence Active
          </span>
        </div>
      </header>

      <div class="content-body">
        <DashboardView v-if="currentTab === 'dashboard'" @navigate="(t) => currentTab = t as Tab" />
        <UsersView v-else-if="currentTab === 'users'" @toast="showToast" />
        <ClientsView v-else-if="currentTab === 'clients'" @toast="showToast" />
        <ServiceUsersView v-else-if="currentTab === 'services'" @toast="showToast" />
        <SessionsView v-else-if="currentTab === 'sessions'" @toast="showToast" />
      </div>
    </main>

    <!-- Global Toast Notifications -->
    <div class="toast-container">
      <div 
        v-for="t in toasts" 
        :key="t.id"
        class="toast"
        :class="t.type === 'error' ? 'toast-error' : 'toast-success'"
      >
        <CheckCircle2 v-if="t.type === 'success'" class="w-4 h-4" />
        <AlertTriangle v-else class="w-4 h-4" />
        <span>{{ t.message }}</span>
      </div>
    </div>
  </div>
</template>
