<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { api, type ServiceUser, type CreateServiceUserRequest, type UpdateServiceUserRequest } from '@/api/client'
import { 
  Cpu, 
  Search, 
  Plus, 
  Edit3, 
  Trash2, 
  X, 
  Check, 
  AlertCircle 
} from 'lucide-vue-next'

const emit = defineEmits<{
  (e: 'toast', message: string, type?: 'success' | 'error'): void
}>()

const serviceUsers = ref<ServiceUser[]>([])
const loading = ref(false)
const searchQuery = ref('')

// Create Modal
const showCreateModal = ref(false)
const createForm = ref<CreateServiceUserRequest>({
  service_name: '',
  client_id: '',
  description: '',
})
const creating = ref(false)

// Edit Modal
const showEditModal = ref(false)
const editingService = ref<ServiceUser | null>(null)
const editForm = ref<{
  service_name: string
  client_id: string
  description: string
}>({
  service_name: '',
  client_id: '',
  description: '',
})
const updating = ref(false)

// Delete Confirm
const serviceToDelete = ref<ServiceUser | null>(null)
const deleting = ref(false)

const filteredServices = computed(() => {
  if (!searchQuery.value) return serviceUsers.value
  const q = searchQuery.value.toLowerCase()
  return serviceUsers.value.filter(s => 
    s.service_name.toLowerCase().includes(q) || 
    (s.description && s.description.toLowerCase().includes(q))
  )
})

async function fetchServiceUsers() {
  loading.value = true
  try {
    const { data, error } = await api.GET('/service-users')
    if (error) {
      emit('toast', 'Failed to load service accounts: ' + error.message, 'error')
    } else if (data) {
      serviceUsers.value = data
    }
  } catch (err: any) {
    emit('toast', 'Error fetching service accounts: ' + err.message, 'error')
  } finally {
    loading.value = false
  }
}

async function handleCreateServiceUser() {
  if (!createForm.value.service_name || !createForm.value.client_id) {
    emit('toast', 'Service name and client ID are required', 'error')
    return
  }

  creating.value = true
  try {
    const { data, error } = await api.POST('/service-users', {
      body: createForm.value
    })

    if (error) {
      emit('toast', 'Create service account error: ' + error.message, 'error')
    } else if (data) {
      emit('toast', `Service account "${data.service_name}" created`, 'success')
      showCreateModal.value = false
      createForm.value = { service_name: '', client_id: '', description: '' }
      await fetchServiceUsers()
    }
  } catch (err: any) {
    emit('toast', 'Error creating service account: ' + err.message, 'error')
  } finally {
    creating.value = false
  }
}

function openEditModal(s: ServiceUser) {
  editingService.value = s
  editForm.value = {
    service_name: s.service_name,
    client_id: s.client_id,
    description: s.description || '',
  }
  showEditModal.value = true
}

async function handleUpdateServiceUser() {
  if (!editingService.value) return
  updating.value = true
  try {
    const payload: UpdateServiceUserRequest = {
      service_name: editForm.value.service_name,
      client_id: editForm.value.client_id,
      description: editForm.value.description,
    }

    const { data, error } = await api.PUT('/service-users/{id}', {
      params: { path: { id: editingService.value.id } },
      body: payload
    })

    if (error) {
      emit('toast', 'Update service account error: ' + error.message, 'error')
    } else if (data) {
      emit('toast', `Service account "${data.service_name}" updated`, 'success')
      showEditModal.value = false
      await fetchServiceUsers()
    }
  } catch (err: any) {
    emit('toast', 'Error updating service account: ' + err.message, 'error')
  } finally {
    updating.value = false
  }
}

async function confirmDeleteServiceUser() {
  if (!serviceToDelete.value) return
  deleting.value = true
  try {
    const { error } = await api.DELETE('/service-users/{id}', {
      params: { path: { id: serviceToDelete.value.id } }
    })
    if (error) {
      emit('toast', 'Delete service account error: ' + error.message, 'error')
    } else {
      emit('toast', `Service account "${serviceToDelete.value.service_name}" deleted`, 'success')
      serviceToDelete.value = null
      await fetchServiceUsers()
    }
  } catch (err: any) {
    emit('toast', 'Error deleting service account: ' + err.message, 'error')
  } finally {
    deleting.value = false
  }
}

onMounted(() => {
  fetchServiceUsers()
})
</script>

<template>
  <div class="card">
    <div class="card-header">
      <div class="card-title-group">
        <h3>Service Accounts</h3>
        <p>Machine-to-machine accounts and automated workers</p>
      </div>
      <div class="card-toolbar">
        <div class="search-wrapper">
          <Search class="search-icon w-4 h-4" />
          <input 
            v-model="searchQuery" 
            type="text" 
            placeholder="Search service accounts..." 
            class="search-input"
          />
        </div>
        <button class="btn btn-primary" @click="showCreateModal = true">
          <Plus class="w-4 h-4" /> Add Service Account
        </button>
      </div>
    </div>

    <!-- Service Users Table -->
    <div class="table-responsive">
      <table class="data-table">
        <thead>
          <tr>
            <th>Service Account</th>
            <th>Client ID Binding</th>
            <th>Description</th>
            <th>Status</th>
            <th style="text-align: right;">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in filteredServices" :key="s.id">
            <td>
              <div class="cell-primary" style="display: flex; align-items: center; gap: 8px;">
                <Cpu class="w-4 h-4 text-purple-400" />
                <span>{{ s.service_name }}</span>
              </div>
            </td>
            <td>
              <span class="cell-mono">{{ s.client_id }}</span>
            </td>
            <td>{{ s.description || '—' }}</td>
            <td>
              <span class="badge badge-success">Active</span>
            </td>
            <td>
              <div class="cell-actions">
                <button class="btn-icon" title="Edit Service Account" @click="openEditModal(s)">
                  <Edit3 class="w-4 h-4" />
                </button>
                <button class="btn-icon danger" title="Delete Service Account" @click="serviceToDelete = s">
                  <Trash2 class="w-4 h-4" />
                </button>
              </div>
            </td>
          </tr>

          <tr v-if="filteredServices.length === 0">
            <td colspan="5">
              <div class="empty-state">
                <Cpu class="empty-icon" />
                <h4>No service accounts found</h4>
                <p>Register machine-to-machine accounts used by background workers or daemons.</p>
                <button class="btn btn-primary btn-sm" @click="showCreateModal = true">
                  Create First Service Account
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Create Service Account Modal -->
    <div v-if="showCreateModal" class="modal-backdrop" @click.self="showCreateModal = false">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3>Create Service Account</h3>
          <button class="btn-icon" @click="showCreateModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <form @submit.prevent="handleCreateServiceUser">
          <div class="modal-body">
            <div class="form-group">
              <label class="form-label">Service Name *</label>
              <input v-model="createForm.service_name" type="text" class="form-input" placeholder="e.g. telemetry-collector" required />
            </div>

            <div class="form-group">
              <label class="form-label">Client ID *</label>
              <input v-model="createForm.client_id" type="text" class="form-input" placeholder="e.g. svc-telemetry-client" required />
            </div>

            <div class="form-group">
              <label class="form-label">Description</label>
              <input v-model="createForm.description" type="text" class="form-input" placeholder="e.g. Scrapes OpenTelemetry metrics" />
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="showCreateModal = false">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="creating">
              <Check v-if="!creating" class="w-4 h-4" />
              <span>{{ creating ? 'Creating...' : 'Create Account' }}</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Edit Service Account Modal -->
    <div v-if="showEditModal" class="modal-backdrop" @click.self="showEditModal = false">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3>Edit Service Account: {{ editingService?.service_name }}</h3>
          <button class="btn-icon" @click="showEditModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <form @submit.prevent="handleUpdateServiceUser">
          <div class="modal-body">
            <div class="form-group">
              <label class="form-label">Service Name</label>
              <input v-model="editForm.service_name" type="text" class="form-input" required />
            </div>

            <div class="form-group">
              <label class="form-label">Client ID</label>
              <input v-model="editForm.client_id" type="text" class="form-input" required />
            </div>

            <div class="form-group">
              <label class="form-label">Description</label>
              <input v-model="editForm.description" type="text" class="form-input" />
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="showEditModal = false">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="updating">
              <span>{{ updating ? 'Saving...' : 'Update Account' }}</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Delete Confirm Modal -->
    <div v-if="serviceToDelete" class="modal-backdrop" @click.self="serviceToDelete = null">
      <div class="modal-dialog" style="max-width: 440px;">
        <div class="modal-header">
          <h3 style="color: #f87171; display: flex; align-items: center; gap: 8px;">
            <AlertCircle class="w-5 h-5" /> Delete Service Account
          </h3>
          <button class="btn-icon" @click="serviceToDelete = null">
            <X class="w-4 h-4" />
          </button>
        </div>
        <div class="modal-body">
          <p style="font-size: 0.9rem; color: var(--text-secondary);">
            Are you sure you want to permanently delete service account <strong style="color: var(--text-primary);">{{ serviceToDelete.service_name }}</strong>?
          </p>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" @click="serviceToDelete = null">Cancel</button>
          <button type="button" class="btn btn-danger" :disabled="deleting" @click="confirmDeleteServiceUser">
            <span>{{ deleting ? 'Deleting...' : 'Delete Permanently' }}</span>
          </button>
        </div>
      </div>
    </div>

  </div>
</template>
