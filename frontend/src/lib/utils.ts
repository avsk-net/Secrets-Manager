import { clsx, type ClassValue } from "clsx"
import { twMerge } from "tailwind-merge"
import { formatDistanceToNow, format } from "date-fns"

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

export function formatDate(dateString: string): string {
  return format(new Date(dateString), "MMM d, yyyy")
}

export function formatDateTime(dateString: string): string {
  return format(new Date(dateString), "MMM d, yyyy HH:mm")
}

export function formatRelative(dateString: string): string {
  return formatDistanceToNow(new Date(dateString), { addSuffix: true })
}

export function truncate(str: string, maxLength: number): string {
  if (str.length <= maxLength) return str
  return str.slice(0, maxLength) + "..."
}

export function getInitials(name: string): string {
  return name
    .split(/[\s_.-]/)
    .slice(0, 2)
    .map((n) => n[0]?.toUpperCase() ?? "")
    .join("")
}

export const ROLE_COLORS = {
  super_admin: "text-purple-400 bg-purple-400/10 border-purple-400/20",
  admin: "text-blue-400 bg-blue-400/10 border-blue-400/20",
  developer: "text-emerald-400 bg-emerald-400/10 border-emerald-400/20",
  readonly: "text-slate-400 bg-slate-400/10 border-slate-400/20",
} as const

export const ROLE_LABELS = {
  super_admin: "Super Admin",
  admin: "Admin",
  developer: "Developer",
  readonly: "Read Only",
} as const

export const SECRET_TYPE_COLORS = {
  kv: "text-violet-400 bg-violet-400/10 border-violet-400/20",
  json: "text-amber-400 bg-amber-400/10 border-amber-400/20",
  binary: "text-cyan-400 bg-cyan-400/10 border-cyan-400/20",
} as const

export const AUDIT_RESULT_COLORS = {
  success: "text-emerald-400 bg-emerald-400/10 border-emerald-400/20",
  failure: "text-red-400 bg-red-400/10 border-red-400/20",
  denied: "text-amber-400 bg-amber-400/10 border-amber-400/20",
} as const

export function getEventTypeIcon(eventType: string): string {
  if (eventType.startsWith("auth.")) return "shield"
  if (eventType.startsWith("secret.")) return "key"
  if (eventType.startsWith("user.")) return "user"
  if (eventType.startsWith("authz.")) return "lock"
  if (eventType.startsWith("key.")) return "refresh-cw"
  return "activity"
}

export function canManageUsers(role: string): boolean {
  return role === "admin" || role === "super_admin"
}

export function canViewAudit(role: string): boolean {
  return role === "admin" || role === "super_admin"
}

export function canDeleteSecrets(role: string): boolean {
  return role === "admin" || role === "super_admin"
}

export function canWriteSecrets(role: string): boolean {
  return role === "developer" || role === "admin" || role === "super_admin"
}
