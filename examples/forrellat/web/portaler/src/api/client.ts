import createClient from 'openapi-fetch'
import type { paths, components } from './schema'

export const api = createClient<paths>({
  baseUrl: '/api/v1',
})

export type User = components['schemas']['UserResponse']
export type CreateUserRequest = components['schemas']['CreateUserRequest']
export type UpdateUserRequest = components['schemas']['UpdateUserRequest']

export type Client = components['schemas']['ClientResponse']
export type CreateClientRequest = components['schemas']['CreateClientRequest']
export type UpdateClientRequest = components['schemas']['UpdateClientRequest']

export type ServiceUser = components['schemas']['ServiceUserResponse']
export type CreateServiceUserRequest = components['schemas']['CreateServiceUserRequest']
export type UpdateServiceUserRequest = components['schemas']['UpdateServiceUserRequest']

export type Session = components['schemas']['SessionResponse']
export type Stats = components['schemas']['StatsResponse']
export type ApiError = components['schemas']['Error']
