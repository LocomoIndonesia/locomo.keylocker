export type ItemType =
  | 'credential'
  | 'api_key'
  | 'env_bundle'
  | 'ssh_key'
  | 'pii'
  | 'contact'
  | 'secure_file'
  | 'secure_note'

export type EnvironmentType = 'dev' | 'staging' | 'prod' | 'personal'

export interface VaultStatus {
  initialized: boolean
  authenticated: boolean
  unlocked: boolean
  key_version: number | null
  auto_lock_minutes: number
  auto_lock_seconds: number
  idle_remaining_seconds: number
}

export interface VaultSection {
  id: string
  parent_id: string | null
  slug: string
  name: string
  project_code: string | null
  icon: string
  created_at: string
  updated_at: string
  item_count: number
}

export interface VaultItemMeta {
  id: string
  section_id: string
  section_name: string
  item_type: ItemType
  handle: string
  title: string
  service_name: string | null
  environment: EnvironmentType
  tags: string[]
  meta_public: Record<string, unknown>
  key_version: number
  rotation_interval_days: number | null
  last_rotated_at: string | null
  created_at: string
  updated_at: string
  file_count: number
}

export interface VaultFileMeta {
  id: string
  filename: string
  mime_type: string
  size_bytes: number
  sha256_plaintext: string
  created_at: string
}

export interface VaultItemDetail extends VaultItemMeta {
  payload: Record<string, unknown>
  files: VaultFileMeta[]
}

export interface AuditLogEntry {
  seq_id: number
  timestamp: string
  actor_type: string
  actor_id: string
  action: string
  target_handle: string | null
  result: string
  metadata_safe: Record<string, unknown>
  prev_hash: string
  entry_hash: string
}

export const ITEM_TYPE_META: Record<
  ItemType,
  { label: string; defaultFields: { key: string; label: string; secret?: boolean; multiline?: boolean }[] }
> = {
  credential: {
    label: 'Server / Login Credential',
    defaultFields: [
      { key: 'host', label: 'Host / URL' },
      { key: 'port', label: 'Port' },
      { key: 'username', label: 'Username' },
      { key: 'password', label: 'Password', secret: true },
      { key: 'notes', label: 'Catatan Opsional', multiline: true },
    ],
  },
  api_key: {
    label: 'API Key / Token',
    defaultFields: [
      { key: 'provider', label: 'Provider / Layanan' },
      { key: 'endpoint', label: 'Base Endpoint URL' },
      { key: 'api_key', label: 'API Key / Secret Token', secret: true },
      { key: 'notes', label: 'Scope / Catatan', multiline: true },
    ],
  },
  env_bundle: {
    label: '.env Bundle',
    defaultFields: [
      { key: 'filename', label: 'Target Filename (mis. .env)' },
      { key: 'raw', label: 'Isi .env (KEY=VALUE)', secret: true, multiline: true },
    ],
  },
  ssh_key: {
    label: 'SSH Keypair',
    defaultFields: [
      { key: 'host', label: 'Server Host / IP' },
      { key: 'port', label: 'SSH Port (default 22)' },
      { key: 'username', label: 'SSH Username (non-root)' },
      { key: 'private_key', label: 'Private Key (Ed25519/RSA)', secret: true, multiline: true },
      { key: 'public_key', label: 'Public Key', multiline: true },
      { key: 'passphrase', label: 'Key Passphrase (opsional)', secret: true },
    ],
  },
  pii: {
    label: 'Data Pribadi (PII)',
    defaultFields: [
      { key: 'full_name', label: 'Nama Lengkap' },
      { key: 'id_number', label: 'NIK / NPWP / Paspor', secret: true },
      { key: 'address', label: 'Alamat', secret: true, multiline: true },
      { key: 'notes', label: 'Catatan Tambahan', multiline: true },
    ],
  },
  contact: {
    label: 'Kontak Sensitif',
    defaultFields: [
      { key: 'name', label: 'Nama Kontak' },
      { key: 'organization', label: 'Organisasi / Klien' },
      { key: 'phone', label: 'Nomor Telepon / WA', secret: true },
      { key: 'email', label: 'Email', secret: true },
      { key: 'notes', label: 'Catatan', multiline: true },
    ],
  },
  secure_file: {
    label: 'File Terenkripsi',
    defaultFields: [
      { key: 'description', label: 'Deskripsi Dokumen / Sertifikat', multiline: true },
    ],
  },
  secure_note: {
    label: 'Catatan Rahasia',
    defaultFields: [
      { key: 'content', label: 'Isi Catatan Rahasia', secret: true, multiline: true },
    ],
  },
}

export const SECRET_KEY_HINTS = ['password', 'passphrase', 'secret', 'token', 'key', 'raw', 'id_number', 'phone', 'email', 'address', 'content']

export function isSensitiveField(key: string): boolean {
  const lower = key.toLowerCase()
  return SECRET_KEY_HINTS.some((h) => lower.includes(h))
}

export function maskSecretValue(val: string): string {
  if (!val) return ''
  if (val.length <= 6) return '••••••••'
  return `••••••••${val.slice(-4)}`
}
