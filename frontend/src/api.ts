/**
 * Secure API Client for locomo.keylocker Web UI.
 * - Uses HttpOnly session cookie (credentials: 'include') — ZERO localStorage/sessionStorage.
 * - Keeps synchronizer/double-submit CSRF token strictly in memory.
 */

let csrfTokenInMemory = ''

export function setCsrfToken(token: string): void {
  csrfTokenInMemory = token
}

export function clearCsrfToken(): void {
  csrfTokenInMemory = ''
}

export async function ensureCsrfToken(): Promise<string> {
  if (csrfTokenInMemory) return csrfTokenInMemory
  const res = await fetch('/api/ui/csrf', { credentials: 'include' })
  if (!res.ok) throw new Error('Gagal menginisialisasi token keamanan CSRF.')
  const data = (await res.json()) as { csrf_token: string }
  csrfTokenInMemory = data.csrf_token
  return csrfTokenInMemory
}

async function parseError(res: Response): Promise<string> {
  try {
    const body = (await res.json()) as { detail?: string }
    if (body.detail) return body.detail
  } catch {
    // ignore non-json
  }
  return `Request gagal (HTTP ${res.status})`
}

export async function apiGet<T>(path: string): Promise<T> {
  const res = await fetch(path, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
  })
  if (!res.ok) throw new Error(await parseError(res))
  return (await res.json()) as T
}

export async function apiMutate<T>(
  method: 'POST' | 'PUT' | 'DELETE',
  path: string,
  body?: unknown,
): Promise<T> {
  const csrf = await ensureCsrfToken()
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-CSRF-Token': csrf,
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
  }
  const res = await fetch(path, {
    method,
    credentials: 'include',
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  })
  if (!res.ok) throw new Error(await parseError(res))
  const data = (await res.json()) as T & { csrf_token?: string }
  if (data && typeof data === 'object' && 'csrf_token' in data && typeof data.csrf_token === 'string') {
    setCsrfToken(data.csrf_token)
  }
  return data
}

export async function apiUploadFile<T>(path: string, file: File): Promise<T> {
  const csrf = await ensureCsrfToken()
  const form = new FormData()
  form.append('file', file)
  const res = await fetch(path, {
    method: 'POST',
    credentials: 'include',
    headers: { 'X-CSRF-Token': csrf },
    body: form,
  })
  if (!res.ok) throw new Error(await parseError(res))
  return (await res.json()) as T
}
