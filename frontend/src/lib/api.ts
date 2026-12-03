import axios, { AxiosError, type AxiosRequestConfig } from "axios"
import type {
  TokenResponse,
  UserResponse,
  UserListResponse,
  UserCreate,
  UserUpdate,
  SecretResponse,
  SecretListResponse,
  SecretVersionResponse,
  SecretCreate,
  SecretUpdate,
  AuditLogListResponse,
  AuditLogResponse,
  ChainVerifyResponse,
  ApiError,
} from "@/types"

// Empty string → relative URLs → Next.js rewrite proxy handles routing to the API
// Set NEXT_PUBLIC_API_URL only when the frontend is deployed without the Next.js server
const BASE_URL = process.env.NEXT_PUBLIC_API_URL ?? ""

const api = axios.create({
  baseURL: BASE_URL,
  headers: { "Content-Type": "application/json" },
  timeout: 15000,
})

// Token storage helpers
const TOKEN_KEY = "sm_access_token"
const REFRESH_KEY = "sm_refresh_token"

export const tokenStorage = {
  getAccess: (): string | null => {
    if (typeof window === "undefined") return null
    return localStorage.getItem(TOKEN_KEY)
  },
  getRefresh: (): string | null => {
    if (typeof window === "undefined") return null
    return localStorage.getItem(REFRESH_KEY)
  },
  set: (access: string, refresh: string) => {
    localStorage.setItem(TOKEN_KEY, access)
    localStorage.setItem(REFRESH_KEY, refresh)
  },
  clear: () => {
    localStorage.removeItem(TOKEN_KEY)
    localStorage.removeItem(REFRESH_KEY)
  },
}

// Request interceptor: attach Bearer token
api.interceptors.request.use((config) => {
  const token = tokenStorage.getAccess()
  if (token) config.headers.Authorization = `Bearer ${token}`
  return config
})

// Response interceptor: auto-refresh on 401
let isRefreshing = false
let failedQueue: Array<{ resolve: (v: string) => void; reject: (e: unknown) => void }> = []

function processQueue(error: unknown, token: string | null) {
  failedQueue.forEach((p) => (error ? p.reject(error) : p.resolve(token!)))
  failedQueue = []
}

api.interceptors.response.use(
  (res) => res,
  async (error: AxiosError) => {
    const original = error.config as AxiosRequestConfig & { _retry?: boolean }
    if (error.response?.status === 401 && !original._retry) {
      if (isRefreshing) {
        return new Promise((resolve, reject) => {
          failedQueue.push({
            resolve: (token) => {
              original.headers = { ...original.headers, Authorization: `Bearer ${token}` }
              resolve(api(original))
            },
            reject,
          })
        })
      }
      original._retry = true
      isRefreshing = true
      const refreshToken = tokenStorage.getRefresh()
      if (!refreshToken) {
        tokenStorage.clear()
        window.location.href = "/login"
        return Promise.reject(error)
      }
      try {
        const { data } = await axios.post<TokenResponse>(`${BASE_URL}/api/v1/auth/refresh`, {
          refresh_token: refreshToken,
        })
        tokenStorage.set(data.access_token, data.refresh_token)
        processQueue(null, data.access_token)
        original.headers = { ...original.headers, Authorization: `Bearer ${data.access_token}` }
        return api(original)
      } catch (refreshError) {
        processQueue(refreshError, null)
        tokenStorage.clear()
        window.location.href = "/login"
        return Promise.reject(refreshError)
      } finally {
        isRefreshing = false
      }
    }
    const data = error.response?.data as ApiError & { exc_type?: string; exc_message?: string }
    const detail = data?.exc_type
      ? `[${data.exc_type}] ${data.exc_message ?? data.detail ?? error.message}`
      : (data?.detail ?? error.message)
    return Promise.reject(new Error(detail))
  }
)

// ── Auth ─────────────────────────────────────────────────────────────────────

export const authApi = {
  login: async (username: string, password: string): Promise<TokenResponse> => {
    const { data } = await api.post<TokenResponse>("/api/v1/auth/login", { username, password })
    tokenStorage.set(data.access_token, data.refresh_token)
    return data
  },

  logout: async (): Promise<void> => {
    const refreshToken = tokenStorage.getRefresh()
    if (refreshToken) {
      await api.post("/api/v1/auth/logout", { refresh_token: refreshToken }).catch(() => {})
    }
    tokenStorage.clear()
  },

  changePassword: async (current_password: string, new_password: string): Promise<void> => {
    await api.post("/api/v1/auth/change-password", { current_password, new_password })
  },
}

// ── Secrets ───────────────────────────────────────────────────────────────────

export const secretsApi = {
  list: async (params: {
    namespace?: string
    page?: number
    page_size?: number
    search?: string
  }): Promise<SecretListResponse> => {
    const { data } = await api.get<SecretListResponse>("/api/v1/secrets", { params })
    return data
  },

  get: async (id: string): Promise<SecretResponse> => {
    const { data } = await api.get<SecretResponse>(`/api/v1/secrets/${id}`)
    return data
  },

  create: async (payload: SecretCreate): Promise<SecretResponse> => {
    const { data } = await api.post<SecretResponse>("/api/v1/secrets", payload)
    return data
  },

  update: async (id: string, payload: SecretUpdate): Promise<SecretResponse> => {
    const { data } = await api.put<SecretResponse>(`/api/v1/secrets/${id}`, payload)
    return data
  },

  delete: async (id: string): Promise<void> => {
    await api.delete(`/api/v1/secrets/${id}`)
  },

  getVersions: async (id: string): Promise<SecretVersionResponse[]> => {
    const { data } = await api.get<SecretVersionResponse[]>(`/api/v1/secrets/${id}/versions`)
    return data
  },

  getVersion: async (id: string, version: number): Promise<SecretResponse> => {
    const { data } = await api.get<SecretResponse>(`/api/v1/secrets/${id}/versions/${version}`)
    return data
  },

  rollback: async (id: string, version: number): Promise<SecretResponse> => {
    const { data } = await api.post<SecretResponse>(`/api/v1/secrets/${id}/rollback`, { version })
    return data
  },
}

// ── Users ─────────────────────────────────────────────────────────────────────

export const usersApi = {
  list: async (params: {
    page?: number
    page_size?: number
    role?: string
    is_active?: boolean
  }): Promise<UserListResponse> => {
    const { data } = await api.get<UserListResponse>("/api/v1/users", { params })
    return data
  },

  me: async (): Promise<UserResponse> => {
    const { data } = await api.get<UserResponse>("/api/v1/users/me")
    return data
  },

  get: async (id: string): Promise<UserResponse> => {
    const { data } = await api.get<UserResponse>(`/api/v1/users/${id}`)
    return data
  },

  create: async (payload: UserCreate): Promise<UserResponse> => {
    const { data } = await api.post<UserResponse>("/api/v1/users", payload)
    return data
  },

  update: async (id: string, payload: UserUpdate): Promise<UserResponse> => {
    const { data } = await api.patch<UserResponse>(`/api/v1/users/${id}`, payload)
    return data
  },
}

// ── Audit ─────────────────────────────────────────────────────────────────────

export const auditApi = {
  list: async (params: {
    event_type?: string
    actor_id?: string
    resource_type?: string
    result?: string
    from_ts?: string
    to_ts?: string
    page?: number
    page_size?: number
  }): Promise<AuditLogListResponse> => {
    const { data } = await api.get<AuditLogListResponse>("/api/v1/audit/logs", { params })
    return data
  },

  get: async (eventId: string): Promise<AuditLogResponse> => {
    const { data } = await api.get<AuditLogResponse>(`/api/v1/audit/logs/${eventId}`)
    return data
  },

  verifyChain: async (): Promise<ChainVerifyResponse> => {
    const { data } = await api.post<ChainVerifyResponse>("/api/v1/audit/verify-chain")
    return data
  },
}

export default api
