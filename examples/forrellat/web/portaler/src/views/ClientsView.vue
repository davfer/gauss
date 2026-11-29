<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { api, type Client, type CreateClientRequest, type UpdateClientRequest } from '@/api/client'
import { 
  KeyRound, 
  Search, 
  Plus, 
  Edit3, 
  Trash2, 
  X, 
  Check, 
  AlertCircle,
  ExternalLink,
  ShieldAlert,
  ShieldCheck
} from 'lucide-vue-next'

const emit = defineEmits<{
  (e: 'toast', message: string, type?: 'success' | 'error'): void
}>()

const clients = ref<Client[]>([])
const loading = ref(false)
const searchQuery = ref('')

// Create Modal State
const showCreateModal = ref(false)
const createForm = ref<{
  client_id: string
  client_name: string
  client_secret: string
  redirect_uris_text: string
  grant_types: string[]
  pkce_required: boolean
}>({
  client_id: '',
  client_name: '',
  client_secret: '',
  redirect_uris_text: 'http://localhost:3000/callback',
  grant_types: ['authorization_code', 'refresh_token'],
  pkce_required: true,
})
const creating = ref(false)

// Edit Modal State
const showEditModal = ref(false)
const editingClient = ref<Client | null>(null)
const editForm = ref<{
  client_name: string
  client_secret: string
  redirect_uris_text: string
  grant_types: string[]
  pkce_required: boolean
}>({
  client_name: '',
  client_secret: '',
  redirect_uris_text: '',
  grant_types: [],
  pkce_required: true,
})
const updating = ref(false)

// Delete Confirm
const clientToDelete = ref<Client | null>(null)
const deleting = ref(false)

const availableGrantTypes = [
  { id: 'authorization_code', label: 'authorization_code (User / SPA / Web)' },
  { id: 'client_credentials', label: 'client_credentials (M2M Service)' },
  { id: 'refresh_token', label: 'refresh_token (Token Refresh)' },
]

const filteredClients = computed(() => {
  if (!searchQuery.value) return clients.value
  const q = searchQuery.value.toLowerCase()
  return clients.value.filter(c => 
    c.client_id.toLowerCase().includes(q) || 
    c.client_name.toLowerCase().includes(q)
  )
})

async function fetchClients() {
  loading.value = true
  try {
    const { data, error } = await api.GET('/clients')
    if (error) {
      emit('toast', 'Failed to load clients: ' + error.message, 'error')
    } else if (data) {
      clients.value = data
    }
  } catch (err: any) {
    emit('toast', 'Error fetching clients: ' + err.message, 'error')
  } finally {
    loading.value = false
  }
}

async function handleCreateClient() {
  if (!createForm.value.client_id || !createForm.value.client_name) {
    emit('toast', 'Client ID and Client Name are required', 'error')
    return
  }

  const redirectUris = createForm.value.redirect_uris_text
    .split('\n')
    .map(u => u.trim())
    .filter(Boolean)

  if (redirectUris.length === 0) {
    emit('toast', 'At least one Redirect URI is required', 'error')
    return
  }

  creating.value = true
  try {
    const payload: CreateClientRequest = {
      client_id: createForm.value.client_id,
      client_name: createForm.value.client_name,
      redirect_uris: redirectUris,
      grant_types: createForm.value.grant_types,
      pkce_required: createForm.value.pkce_required,
    }
    if (createForm.value.client_secret) {
      payload.client_secret = createForm.value.client_secret
    }

    const { data, error } = await api.POST('/clients', {
      body: payload
    })

    if (error) {
      emit('toast', 'Create client error: ' + error.message, 'error')
    } else if (data) {
      emit('toast', `Client "${data.client_name}" registered`, 'success')
      showCreateModal.value = false
      createForm.value = {
        client_id: '',
        client_name: '',
        client_secret: '',
        redirect_uris_text: 'http://localhost:3000/callback',
        grant_types: ['authorization_code', 'refresh_token'],
        pkce_required: true,
      }
      await fetchClients()
    }
  } catch (err: any) {
    emit('toast', 'Error creating client: ' + err.message, 'error')
  } finally {
    creating.value = false
  }
}

function openEditModal(c: Client) {
  editingClient.value = c
  editForm.value = {
    client_name: c.client_name,
    client_secret: '',
    redirect_uris_text: c.redirect_uris.join('\n'),
    grant_types: [...c.grant_types],
    pkce_required: c.pkce_required ?? true,
  }
  showEditModal.value = true
}

async function handleUpdateClient() {
  if (!editingClient.value) return
  updating.value = true
  try {
    const redirectUris = editForm.value.redirect_uris_text
      .split('\n')
      .map(u => u.trim())
      .filter(Boolean)

    const payload: UpdateClientRequest = {
      client_name: editForm.value.client_name,
      redirect_uris: redirectUris,
      grant_types: editForm.value.grant_types,
      pkce_required: editForm.value.pkce_required,
    }
    if (editForm.value.client_secret) {
      payload.client_secret = editForm.value.client_secret
    }

    const { data, error } = await api.PUT('/clients/{id}', {
      params: { path: { id: editingClient.value.id } },
      body: payload
    })

    if (error) {
      emit('toast', 'Update client error: ' + error.message, 'error')
    } else if (data) {
      emit('toast', `Client "${data.client_name}" updated`, 'success')
      showEditModal.value = false
      await fetchClients()
    }
  } catch (err: any) {
    emit('toast', 'Error updating client: ' + err.message, 'error')
  } finally {
    updating.value = false
  }
}

async function confirmDeleteClient() {
  if (!clientToDelete.value) return
  deleting.value = true
  try {
    const { error } = await api.DELETE('/clients/{id}', {
      params: { path: { id: clientToDelete.value.id } }
    })
    if (error) {
      emit('toast', 'Delete client error: ' + error.message, 'error')
    } else {
      emit('toast', `Client "${clientToDelete.value.client_name}" deleted`, 'success')
      clientToDelete.value = null
      await fetchClients()
    }
  } catch (err: any) {
    emit('toast', 'Error deleting client: ' + err.message, 'error')
  } finally {
    deleting.value = false
  }
}

onMounted(() => {
  fetchClients()
})
</script>

<template>
  <div class="card">
    <div class="card-header">
      <div class="card-title-group">
        <h3>OAuth 2.0 / OIDC Clients</h3>
        <p>Registered client applications connecting to Forrellat Authorization Server</p>
      </div>
      <div class="card-toolbar">
        <div class="search-wrapper">
          <Search class="search-icon w-4 h-4" />
          <input 
            v-model="searchQuery" 
            type="text" 
            placeholder="Search clients..." 
            class="search-input"
          />
        </div>
        <button class="btn btn-primary" @click="showCreateModal = true">
          <Plus class="w-4 h-4" /> Register Client
        </button>
      </div>
    </div>

    <!-- Clients Table -->
    <div class="table-responsive">
      <table class="data-table">
        <thead>
          <tr>
            <th>Application</th>
            <th>Client ID</th>
            <th>Grant Types</th>
            <th>Redirect URIs</th>
            <th>PKCE</th>
            <th style="text-align: right;">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="c in filteredClients" :key="c.id">
            <td>
              <div class="cell-primary">{{ c.client_name }}</div>
            </td>
            <td>
              <span class="cell-mono">{{ c.client_id }}</span>
            </td>
            <td>
              <div class="tag-list">
                <span v-for="gt in c.grant_types" :key="gt" class="badge badge-neutral">
                  {{ gt }}
                </span>
              </div>
            </td>
            <td>
              <div class="tag-list">
                <span v-for="uri in c.redirect_uris" :key="uri" class="badge badge-info" style="font-family: var(--font-mono); font-size: 0.7rem;">
                  {{ uri }}
                </span>
              </div>
            </td>
            <td>
              <span v-if="c.pkce_required" class="badge badge-success" title="RFC 7636 PKCE Enforced">
                <ShieldCheck class="w-3.5 h-3.5" /> Enforced
              </span>
              <span v-else class="badge badge-warning" title="PKCE Optional">
                Optional
              </span>
            </td>
            <td>
              <div class="cell-actions">
                <button class="btn-icon" title="Edit Client" @click="openEditModal(c)">
                  <Edit3 class="w-4 h-4" />
                </button>
                <button class="btn-icon danger" title="Delete Client" @click="clientToDelete = c">
                  <Trash2 class="w-4 h-4" />
                </button>
              </div>
            </td>
          </tr>

          <tr v-if="filteredClients.length === 0">
            <td colspan="6">
              <div class="empty-state">
                <KeyRound class="empty-icon" />
                <h4>No OAuth clients registered</h4>
                <p>Register third-party or internal applications that exchange authorization codes or credentials.</p>
                <button class="btn btn-primary btn-sm" @click="showCreateModal = true">
                  Register First Client
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Register Client Modal -->
    <div v-if="showCreateModal" class="modal-backdrop" @click.self="showCreateModal = false">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3>Register OAuth 2.0 / OIDC Client</h3>
          <button class="btn-icon" @click="showCreateModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <form @submit.prevent="handleCreateClient">
          <div class="modal-body">
            <div class="form-group">
              <label class="form-label">Client Name *</label>
              <input v-model="createForm.client_name" type="text" class="form-input" placeholder="e.g. Acme Web Portal" required />
            </div>

            <div class="form-group">
              <label class="form-label">Client ID *</label>
              <input v-model="createForm.client_id" type="text" class="form-input" placeholder="e.g. acme-web-client" required />
            </div>

            <div class="form-group">
              <label class="form-label">Client Secret (Optional for Public SPAs)</label>
              <input v-model="createForm.client_secret" type="password" class="form-input" placeholder="••••••••••••" />
            </div>

            <div class="form-group">
              <label class="form-label">Redirect URIs (one per line) *</label>
              <textarea v-model="createForm.redirect_uris_text" class="form-textarea" rows="3" placeholder="https://example.com/callback" required></textarea>
            </div>

            <div class="form-group">
              <label class="form-label">Allowed Grant Types</label>
              <div style="display: flex; flex-direction: column; gap: 8px; margin-top: 4px;">
                <label v-for="gt in availableGrantTypes" :key="gt.id" class="checkbox-group">
                  <input type="checkbox" :value="gt.id" v-model="createForm.grant_types" class="checkbox-input" />
                  <span style="font-size: 0.85rem;">{{ gt.label }}</span>
                </label>
              </div>
            </div>

            <div class="form-group">
              <label class="checkbox-group" style="margin-top: 4px;">
                <input type="checkbox" v-model="createForm.pkce_required" class="checkbox-input" />
                <span style="font-size: 0.85rem; font-weight: 600;">Enforce RFC 7636 PKCE (Recommended)</span>
              </label>
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="showCreateModal = false">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="creating">
              <Check v-if="!creating" class="w-4 h-4" />
              <span>{{ creating ? 'Registering...' : 'Register Client' }}</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Edit Client Modal -->
    <div v-if="showEditModal" class="modal-backdrop" @click.self="showEditModal = false">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3>Edit Client: {{ editingClient?.client_id }}</h3>
          <button class="btn-icon" @click="showEditModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <form @submit.prevent="handleUpdateClient">
          <div class="modal-body">
            <div class="form-group">
              <label class="form-label">Client Name</label>
              <input v-model="editForm.client_name" type="text" class="form-input" required />
            </div>

            <div class="form-group">
              <label class="form-label">Client Secret (Leave blank to keep existing)</label>
              <input v-model="editForm.client_secret" type="password" class="form-input" placeholder="••••••••••••" />
            </div>

            <div class="form-group">
              <label class="form-label">Redirect URIs (one per line)</label>
              <textarea v-model="editForm.redirect_uris_text" class="form-textarea" rows="3" required></textarea>
            </div>

            <div class="form-group">
              <label class="form-label">Allowed Grant Types</label>
              <div style="display: flex; flex-direction: column; gap: 8px; margin-top: 4px;">
                <label v-for="gt in availableGrantTypes" :key="gt.id" class="checkbox-group">
                  <input type="checkbox" :value="gt.id" v-model="editForm.grant_types" class="checkbox-input" />
                  <span style="font-size: 0.85rem;">{{ gt.label }}</span>
                </label>
              </div>
            </div>

            <div class="form-group">
              <label class="checkbox-group">
                <input type="checkbox" v-model="editForm.pkce_required" class="checkbox-input" />
                <span style="font-size: 0.85rem; font-weight: 600;">Enforce RFC 7636 PKCE</span>
              </label>
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="showEditModal = false">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="updating">
              <span>{{ updating ? 'Saving...' : 'Update Client' }}</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Delete Confirm Modal -->
    <div v-if="clientToDelete" class="modal-backdrop" @click.self="clientToDelete = null">
      <div class="modal-dialog" style="max-width: 440px;">
        <div class="modal-header">
          <h3 style="color: #f87171; display: flex; align-items: center; gap: 8px;">
            <AlertCircle class="w-5 h-5" /> Delete Client
          </h3>
          <button class="btn-icon" @click="clientToDelete = null">
            <X class="w-4 h-4" />
          </button>
        </div>
        <div class="modal-body">
          <p style="font-size: 0.9rem; color: var(--text-secondary);">
            Are you sure you want to permanently delete client <strong style="color: var(--text-primary);">{{ clientToDelete.client_name }}</strong> (<code>{{ clientToDelete.client_id }}</code>)?
          </p>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" @click="clientToDelete = null">Cancel</button>
          <button type="button" class="btn btn-danger" :disabled="deleting" @click="confirmDeleteClient">
            <span>{{ deleting ? 'Deleting...' : 'Delete Permanently' }}</span>
          </button>
        </div>
      </div>
    </div>

  </div>
</template>
