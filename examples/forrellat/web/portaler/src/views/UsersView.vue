<script setup lang="ts">
import { ref, computed, onMounted } from 'vue'
import { api, type User, type CreateUserRequest, type UpdateUserRequest } from '@/api/client'
import { 
  Users, 
  Search, 
  Plus, 
  Edit3, 
  Trash2, 
  X, 
  Check, 
  AlertCircle,
  KeyRound
} from 'lucide-vue-next'

const emit = defineEmits<{
  (e: 'toast', message: string, type?: 'success' | 'error'): void
}>()

const users = ref<User[]>([])
const loading = ref(false)
const searchQuery = ref('')

// Create Modal State
const showCreateModal = ref(false)
const createForm = ref<CreateUserRequest>({
  username: '',
  email: '',
  password: '',
  name: '',
})
const creating = ref(false)

// Edit Modal State
const showEditModal = ref(false)
const editingUser = ref<User | null>(null)
const editForm = ref<{
  email: string
  name: string
  password?: string
}>({
  email: '',
  name: '',
})
const updating = ref(false)

// Delete Confirm Modal
const userToDelete = ref<User | null>(null)
const deleting = ref(false)

const filteredUsers = computed(() => {
  if (!searchQuery.value) return users.value
  const q = searchQuery.value.toLowerCase()
  return users.value.filter(u => 
    u.username.toLowerCase().includes(q) || 
    u.email.toLowerCase().includes(q) ||
    (u.name && u.name.toLowerCase().includes(q))
  )
})

async function fetchUsers() {
  loading.value = true
  try {
    const { data, error } = await api.GET('/users')
    if (error) {
      emit('toast', 'Failed to load users: ' + error.message, 'error')
    } else if (data) {
      users.value = data
    }
  } catch (err: any) {
    emit('toast', 'Error fetching users: ' + err.message, 'error')
  } finally {
    loading.value = false
  }
}

async function handleCreateUser() {
  if (!createForm.value.username || !createForm.value.email || !createForm.value.password) {
    emit('toast', 'Username, email and password are required', 'error')
    return
  }

  creating.value = true
  try {
    const { data, error } = await api.POST('/users', {
      body: createForm.value
    })
    if (error) {
      emit('toast', 'Create user error: ' + error.message, 'error')
    } else if (data) {
      emit('toast', `User "${data.username}" created successfully`, 'success')
      showCreateModal.value = false
      createForm.value = { username: '', email: '', password: '', name: '' }
      await fetchUsers()
    }
  } catch (err: any) {
    emit('toast', 'Error creating user: ' + err.message, 'error')
  } finally {
    creating.value = false
  }
}

function openEditModal(u: User) {
  editingUser.value = u
  editForm.value = {
    email: u.email,
    name: u.name || '',
    password: '',
  }
  showEditModal.value = true
}

async function handleUpdateUser() {
  if (!editingUser.value) return
  updating.value = true
  try {
    const payload: UpdateUserRequest = {
      email: editForm.value.email,
      name: editForm.value.name,
    }
    if (editForm.value.password) {
      payload.password = editForm.value.password
    }

    const { data, error } = await api.PUT('/users/{id}', {
      params: { path: { id: editingUser.value.id } },
      body: payload
    })

    if (error) {
      emit('toast', 'Update user error: ' + error.message, 'error')
    } else if (data) {
      emit('toast', `User "${data.username}" updated successfully`, 'success')
      showEditModal.value = false
      await fetchUsers()
    }
  } catch (err: any) {
    emit('toast', 'Error updating user: ' + err.message, 'error')
  } finally {
    updating.value = false
  }
}

async function confirmDeleteUser() {
  if (!userToDelete.value) return
  deleting.value = true
  try {
    const { error } = await api.DELETE('/users/{id}', {
      params: { path: { id: userToDelete.value.id } }
    })
    if (error) {
      emit('toast', 'Delete user error: ' + error.message, 'error')
    } else {
      emit('toast', `User "${userToDelete.value.username}" deleted`, 'success')
      userToDelete.value = null
      await fetchUsers()
    }
  } catch (err: any) {
    emit('toast', 'Error deleting user: ' + err.message, 'error')
  } finally {
    deleting.value = false
  }
}

function formatDate(iso?: string) {
  if (!iso) return '—'
  return new Date(iso).toLocaleDateString(undefined, {
    month: 'short',
    day: 'numeric',
    year: 'numeric'
  })
}

onMounted(() => {
  fetchUsers()
})
</script>

<template>
  <div class="card">
    <div class="card-header">
      <div class="card-title-group">
        <h3>User Management</h3>
        <p>Interactive human accounts authenticated via Gauss & Forrellat IdP</p>
      </div>
      <div class="card-toolbar">
        <div class="search-wrapper">
          <Search class="search-icon w-4 h-4" />
          <input 
            v-model="searchQuery" 
            type="text" 
            placeholder="Search users..." 
            class="search-input"
          />
        </div>
        <button class="btn btn-primary" @click="showCreateModal = true">
          <Plus class="w-4 h-4" /> Add User
        </button>
      </div>
    </div>

    <!-- Users Table -->
    <div class="table-responsive">
      <table class="data-table">
        <thead>
          <tr>
            <th>User</th>
            <th>Email</th>
            <th>Status</th>
            <th>Created</th>
            <th style="text-align: right;">Actions</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="u in filteredUsers" :key="u.id">
            <td>
              <div style="display: flex; align-items: center; gap: 10px;">
                <div style="width: 32px; height: 32px; border-radius: 50%; background: var(--accent-light); color: var(--accent); display: flex; align-items: center; justify-content: center; font-weight: 600; font-size: 0.8rem;">
                  {{ u.username.slice(0, 2).toUpperCase() }}
                </div>
                <div>
                  <div class="cell-primary">{{ u.name || u.username }}</div>
                  <div class="cell-mono">@{{ u.username }}</div>
                </div>
              </div>
            </td>
            <td>{{ u.email }}</td>
            <td>
              <span class="badge badge-success">Active</span>
            </td>
            <td>{{ formatDate(u.created_at) }}</td>
            <td>
              <div class="cell-actions">
                <button class="btn-icon" title="Edit User" @click="openEditModal(u)">
                  <Edit3 class="w-4 h-4" />
                </button>
                <button class="btn-icon danger" title="Delete User" @click="userToDelete = u">
                  <Trash2 class="w-4 h-4" />
                </button>
              </div>
            </td>
          </tr>

          <tr v-if="filteredUsers.length === 0">
            <td colspan="5">
              <div class="empty-state">
                <Users class="empty-icon" />
                <h4>No users found</h4>
                <p>No interactive accounts matched your search criteria, or none have been added yet.</p>
                <button class="btn btn-primary btn-sm" @click="showCreateModal = true">
                  Create First User
                </button>
              </div>
            </td>
          </tr>
        </tbody>
      </table>
    </div>

    <!-- Create User Modal -->
    <div v-if="showCreateModal" class="modal-backdrop" @click.self="showCreateModal = false">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3>Create Interactive User</h3>
          <button class="btn-icon" @click="showCreateModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <form @submit.prevent="handleCreateUser">
          <div class="modal-body">
            <div class="form-group">
              <label class="form-label">Username *</label>
              <input v-model="createForm.username" type="text" class="form-input" placeholder="e.g. alice" required />
            </div>

            <div class="form-group">
              <label class="form-label">Email Address *</label>
              <input v-model="createForm.email" type="email" class="form-input" placeholder="e.g. alice@example.com" required />
            </div>

            <div class="form-group">
              <label class="form-label">Display Name</label>
              <input v-model="createForm.name" type="text" class="form-input" placeholder="e.g. Alice Smith" />
            </div>

            <div class="form-group">
              <label class="form-label">Password *</label>
              <input v-model="createForm.password" type="password" class="form-input" placeholder="••••••••••••" required />
              <span class="form-help">Secured with bcrypt hash for Gauss credential proofing.</span>
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="showCreateModal = false">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="creating">
              <Check v-if="!creating" class="w-4 h-4" />
              <span>{{ creating ? 'Creating...' : 'Save User' }}</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Edit User Modal -->
    <div v-if="showEditModal" class="modal-backdrop" @click.self="showEditModal = false">
      <div class="modal-dialog">
        <div class="modal-header">
          <h3>Edit User: {{ editingUser?.username }}</h3>
          <button class="btn-icon" @click="showEditModal = false">
            <X class="w-4 h-4" />
          </button>
        </div>
        <form @submit.prevent="handleUpdateUser">
          <div class="modal-body">
            <div class="form-group">
              <label class="form-label">Email Address</label>
              <input v-model="editForm.email" type="email" class="form-input" required />
            </div>

            <div class="form-group">
              <label class="form-label">Display Name</label>
              <input v-model="editForm.name" type="text" class="form-input" />
            </div>

            <div class="form-group">
              <label class="form-label">New Password (leave blank to keep current)</label>
              <input v-model="editForm.password" type="password" class="form-input" placeholder="••••••••••••" />
            </div>
          </div>
          <div class="modal-footer">
            <button type="button" class="btn btn-secondary" @click="showEditModal = false">Cancel</button>
            <button type="submit" class="btn btn-primary" :disabled="updating">
              <span>{{ updating ? 'Saving...' : 'Update User' }}</span>
            </button>
          </div>
        </form>
      </div>
    </div>

    <!-- Delete Confirm Modal -->
    <div v-if="userToDelete" class="modal-backdrop" @click.self="userToDelete = null">
      <div class="modal-dialog" style="max-width: 440px;">
        <div class="modal-header">
          <h3 style="color: #f87171; display: flex; align-items: center; gap: 8px;">
            <AlertCircle class="w-5 h-5" /> Delete User
          </h3>
          <button class="btn-icon" @click="userToDelete = null">
            <X class="w-4 h-4" />
          </button>
        </div>
        <div class="modal-body">
          <p style="font-size: 0.9rem; color: var(--text-secondary);">
            Are you sure you want to permanently delete user <strong style="color: var(--text-primary);">{{ userToDelete.username }}</strong>? This action cannot be undone.
          </p>
        </div>
        <div class="modal-footer">
          <button type="button" class="btn btn-secondary" @click="userToDelete = null">Cancel</button>
          <button type="button" class="btn btn-danger" :disabled="deleting" @click="confirmDeleteUser">
            <span>{{ deleting ? 'Deleting...' : 'Delete Permanently' }}</span>
          </button>
        </div>
      </div>
    </div>

  </div>
</template>
