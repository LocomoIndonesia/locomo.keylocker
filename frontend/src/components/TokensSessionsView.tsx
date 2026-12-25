import { FormEvent, useEffect, useState } from 'react'
import { Copy, Key, Play, PowerOff, RefreshCw, Server, ShieldAlert, Terminal, X } from 'lucide-react'
import { apiGet, apiMutate } from '../api'
import { VaultItemMeta, VaultSection } from '../types'

interface AgentTokenRecord {
  id: string
  name: string
  agent_harness: string
  token_prefix: string
  allowed_section_ids: string[]
  allowed_modes: string[]
  require_hitl_for_prod: boolean
  rotation_policy: string
  expires_at: string
  revoked_at: string | null
  last_used_at: string | null
  created_at: string
}

interface SSHCaRecord {
  id: string
  ca_name: string
  key_type: string
  public_key_openssh: string
  default_ttl_seconds: number
  max_ttl_seconds: number
  allowed_principals: string[]
}

interface SSHSessionRecord {
  session_id: string
  token_name: string
  agent_harness: string
  target_title: string
  target_handle: string
  environment: string
  mode: string
  policy_profile: string
  status: string
  expires_at: string
}

interface TokensSessionsViewProps {
  sections: VaultSection[]
  items: VaultItemMeta[]
  onNotify: (msg: string) => void
}

const ALL_MODES = ['metadata', 'ssh_session', 'ssh_cert', 'deploy', 'http_proxy', 'git_proxy', 'db_proxy', 'exec_broker', 'tmpfs_lease']

export function TokensSessionsView({ sections, items, onNotify }: TokensSessionsViewProps) {
  const [tokens, setTokens] = useState<AgentTokenRecord[]>([])
  const [sessions, setSessions] = useState<SSHSessionRecord[]>([])
  const [cas, setCas] = useState<SSHCaRecord[]>([])
  const [oneTimeSecret, setOneTimeSecret] = useState<{ title: string; value: string } | null>(null)

  // Create Token Modal
  const [showTokModal, setShowTokModal] = useState(false)
  const [tokName, setTokName] = useState('')
  const [tokHarness, setTokHarness] = useState('antigravity')
  const [tokSections, setTokSections] = useState<string[]>([])
  const [tokModes, setTokModes] = useState<string[]>(['metadata', 'ssh_session', 'deploy'])
  const [tokDays, setTokDays] = useState(30)
  const [tokHitl, setTokHitl] = useState(true)

  // Start SSH Session Modal
  const [showSessModal, setShowSessModal] = useState(false)
  const [sessTokenId, setSessTokenId] = useState('')
  const [sessItemId, setSessItemId] = useState('')
  const [sessProfile, setSessProfile] = useState<'readonly_diag' | 'guarded_prod' | 'free_dev'>('guarded_prod')
  const [sessMinutes, setSessMinutes] = useState(60)

  // Init SSH CA Modal
  const [showCaModal, setShowCaModal] = useState(false)
  const [caName, setCaName] = useState('locomo-vps-ca')
  const [caPrincipals, setCaPrincipals] = useState('locomo-agent')

  const serverItems = items.filter((i) => i.item_type === 'ssh_key' || i.item_type === 'credential')

  async function refreshAll() {
    const [tRes, sRes, cRes] = await Promise.all([
      apiGet<{ tokens: AgentTokenRecord[] }>('/api/ui/tokens'),
      apiGet<{ sessions: SSHSessionRecord[] }>('/api/ui/ssh-sessions'),
      apiGet<{ cas: SSHCaRecord[] }>('/api/ui/ssh-ca'),
    ])
    setTokens(tRes.tokens)
    setSessions(sRes.sessions)
    setCas(cRes.cas)
  }

  useEffect(() => {
    void refreshAll()
  }, [])

  async function handleCreateToken(e: FormEvent) {
    e.preventDefault()
    try {
      const res = await apiMutate<{ name: string; plaintext_token_once: string }>('POST', '/api/ui/tokens', {
        name: tokName.trim(),
        agent_harness: tokHarness,
        allowed_section_ids: tokSections,
        allowed_modes: tokModes,
        require_hitl_for_prod: tokHitl,
        expires_in_days: tokDays,
      })
      setShowTokModal(false)
      setTokName('')
      setOneTimeSecret({
        title: `Agent Capability Token: ${res.name} (Ditampilkan 1x Saja!)`,
        value: res.plaintext_token_once,
      })
      await refreshAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal membuat token.')
    }
  }

  async function handleRotateToken(id: string, name: string) {
    try {
      const res = await apiMutate<{ plaintext_token_once: string }>('POST', `/api/ui/tokens/${id}/rotate`)
      setOneTimeSecret({
        title: `Token Baru Hasil Rotasi: ${name} (Ditampilkan 1x Saja!)`,
        value: res.plaintext_token_once,
      })
      await refreshAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal merotasi token.')
    }
  }

  async function handleRevokeToken(id: string, name: string) {
    try {
      await apiMutate('POST', `/api/ui/tokens/${id}/revoke`)
      onNotify(`Token '${name}' dan seluruh sesi SSH aktifnya telah dicabut.`)
      await refreshAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal mencabut token.')
    }
  }

  async function handleStartSession(e: FormEvent) {
    e.preventDefault()
    try {
      const res = await apiMutate<{ session_id: string }>('POST', '/api/ui/ssh-sessions', {
        token_id: sessTokenId,
        target_item_id: sessItemId,
        policy_profile: sessProfile,
        ttl_minutes: sessMinutes,
      })
      setShowSessModal(false)
      onNotify(`Sesi SSH aktif dimulai (ID: ${res.session_id.slice(0, 8)}…).`)
      await refreshAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal memulai sesi SSH.')
    }
  }

  async function handleKillSession(sessionId: string) {
    try {
      await apiMutate('POST', `/api/ui/ssh-sessions/${sessionId}/revoke`)
      onNotify('Kill Switch aktif: Sesi SSH langsung dihentikan.')
      await refreshAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal menghentikan sesi.')
    }
  }

  async function handleInitCa(e: FormEvent) {
    e.preventDefault()
    try {
      await apiMutate('POST', '/api/ui/ssh-ca/init', {
        ca_name: caName.trim(),
        allowed_principals: caPrincipals
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
      })
      setShowCaModal(false)
      onNotify('OpenSSH CA Ed25519 berhasil dibuat dan dienkripsi di Vault.')
      await refreshAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal membuat OpenSSH CA.')
    }
  }

  async function copyText(label: string, text: string) {
    await navigator.clipboard.writeText(text)
    onNotify(`${label} disalin ke clipboard.`)
  }

  return (
    <div className="flex-1 overflow-auto p-6 space-y-8">
      {/* One-Time Secret Banner Modal */}
      {oneTimeSecret && (
        <div className="rounded-2xl border border-amber-500/50 bg-amber-500/10 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-amber-300 font-semibold text-sm">
              <ShieldAlert className="h-4 w-4" />
              <span>{oneTimeSecret.title}</span>
            </div>
            <button
              type="button"
              onClick={() => setOneTimeSecret(null)}
              className="text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="h-4 w-4" />
            </button>
          </div>
          <p className="text-xs text-amber-100/80">
            Salin sekarang. Token ini hanya disimpan dalam bentuk hash Argon2id dan tidak akan pernah bisa dilihat lagi.
          </p>
          <div className="flex items-center gap-2 rounded-lg border border-amber-500/30 bg-slate-950 p-3">
            <code className="flex-1 font-mono text-xs text-teal-300 break-all">{oneTimeSecret.value}</code>
            <button
              type="button"
              onClick={() => void copyText('Agent Token', oneTimeSecret.value)}
              className="rounded-lg bg-teal-600 hover:bg-teal-500 px-3 py-1.5 text-xs font-medium text-white inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Copy className="h-3.5 w-3.5" /> Salin
            </button>
          </div>
        </div>
      )}

      {/* Section 1: Agent Capability Tokens */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Key className="h-4 w-4 text-teal-400" /> Agent Capability Tokens
            </h2>
            <p className="text-xs text-slate-400">
              Token akses terikat proyek & mode untuk Claude Code, Antigravity, Codex, atau OpenCode (Zero-Plaintext).
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowTokModal(true)}
            className="rounded-lg bg-teal-600 hover:bg-teal-500 px-3.5 py-2 text-xs font-medium text-white cursor-pointer"
          >
            + Terbitkan Token Agen
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {tokens.length === 0 ? (
            <div className="md:col-span-2 rounded-xl border border-dashed border-slate-800 p-6 text-center text-xs text-slate-500">
              Belum ada Agent Capability Token. Terbitkan satu token per proyek/agen.
            </div>
          ) : (
            tokens.map((t) => {
              const active = !t.revoked_at && new Date(t.expires_at) > new Date()
              return (
                <div key={t.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-medium text-sm text-white">{t.name}</span>
                        <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                          {t.agent_harness}
                        </span>
                        <span
                          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                            active ? 'bg-emerald-500/15 text-emerald-300' : 'bg-rose-500/15 text-rose-300'
                          }`}
                        >
                          {active ? 'AKTIF' : 'REVOKED/EXPIRED'}
                        </span>
                      </div>
                      <p className="font-mono text-[11px] text-slate-500 mt-0.5">
                        {t.token_prefix}… • Exp: {new Date(t.expires_at).toLocaleDateString()}
                      </p>
                    </div>
                    <div className="flex items-center gap-1">
                      <button
                        type="button"
                        onClick={() => void handleRotateToken(t.id, t.name)}
                        className="rounded border border-slate-700 hover:bg-slate-800 px-2 py-1 text-[11px] text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                        title="Rotasi secret token"
                      >
                        <RefreshCw className="h-3 w-3" /> Rotate
                      </button>
                      {active && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeToken(t.id, t.name)}
                          className="rounded border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-2 py-1 text-[11px] text-rose-200 cursor-pointer"
                        >
                          Revoke
                        </button>
                      )}
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1">
                    {t.allowed_modes.map((m) => (
                      <span key={m} className="rounded bg-slate-950 border border-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-teal-300">
                        {m}
                      </span>
                    ))}
                  </div>
                </div>
              )
            })
          )}
        </div>
      </section>

      {/* Section 2: Active SSH Sessions & 1-Click Kill Switch */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Terminal className="h-4 w-4 text-teal-400" /> Sesi SSH Agen & Kill Switch (Pola 1)
            </h2>
            <p className="text-xs text-slate-400">
              Berikan jendela kerja SSH terukur (cPanel / VPS Ubuntu) tanpa pernah menyerahkan SSH Private Key ke agen.
            </p>
          </div>
          <button
            type="button"
            disabled={tokens.length === 0 || serverItems.length === 0}
            onClick={() => {
              setSessTokenId(tokens.find((t) => !t.revoked_at)?.id || '')
              setSessItemId(serverItems[0]?.id || '')
              setShowSessModal(true)
            }}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-40 px-3.5 py-2 text-xs font-medium text-white cursor-pointer"
          >
            <Play className="h-3.5 w-3.5" /> Mulai Sesi SSH
          </button>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900 border-b border-slate-800 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Agen / Token</th>
                <th className="px-4 py-2.5">Target Server</th>
                <th className="px-4 py-2.5">Mode & Profil</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">Berakhir</th>
                <th className="px-4 py-2.5 text-right">Aksi</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {sessions.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                    Belum ada sesi SSH.
                  </td>
                </tr>
              ) : (
                sessions.map((s) => (
                  <tr key={s.session_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-slate-200">
                      {s.token_name} <span className="text-slate-500">({s.agent_harness})</span>
                    </td>
                    <td className="px-4 py-2.5">
                      <div className="text-slate-200">{s.target_title}</div>
                      <div className="font-mono text-[10px] text-teal-400">{s.target_handle}</div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-300">
                      {s.mode} / {s.policy_profile}
                    </td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                          s.status === 'ACTIVE'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : s.status === 'PENDING_HITL'
                              ? 'bg-amber-500/15 text-amber-300'
                              : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {s.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {new Date(s.expires_at).toLocaleTimeString()}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {(s.status === 'ACTIVE' || s.status === 'PENDING_HITL') && (
                        <button
                          type="button"
                          onClick={() => void handleKillSession(s.session_id)}
                          className="inline-flex items-center gap-1 rounded-md bg-rose-600 hover:bg-rose-500 px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer"
                        >
                          <PowerOff className="h-3 w-3" /> Kill Switch
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Section 3: OpenSSH CA for Ubuntu VPS (Pola 2) */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Server className="h-4 w-4 text-teal-400" /> OpenSSH Certificate Authority (Pola 2 — VPS Ubuntu)
            </h2>
            <p className="text-xs text-slate-400">
              Terbitkan sertifikat SSH Ed25519 sementara yang kedaluwarsa otomatis di sisi server VPS Ubuntu (`TrustedUserCAKeys`).
            </p>
          </div>
          <button
            type="button"
            onClick={() => setShowCaModal(true)}
            className="rounded-lg border border-teal-500/40 bg-teal-500/10 hover:bg-teal-500/20 px-3.5 py-2 text-xs font-medium text-teal-200 cursor-pointer"
          >
            + Inisialisasi OpenSSH CA
          </button>
        </div>

        {cas.map((ca) => (
          <div key={ca.id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-sm text-white">
                {ca.ca_name} <span className="font-mono text-xs text-teal-400">({ca.key_type})</span>
              </span>
              <span className="text-xs text-slate-400">
                Principals: <code className="text-teal-300">{ca.allowed_principals.join(', ')}</code>
              </span>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 flex items-start justify-between gap-2">
              <code className="font-mono text-[11px] text-slate-300 break-all">{ca.public_key_openssh}</code>
              <button
                type="button"
                onClick={() => void copyText('CA Public Key', ca.public_key_openssh)}
                className="p-1.5 text-slate-400 hover:text-white cursor-pointer shrink-0"
              >
                <Copy className="h-3.5 w-3.5" />
              </button>
            </div>
            <p className="text-[11px] text-slate-400">
              Setup 1x di VPS Ubuntu: simpan kunci publik di atas ke <code>/etc/ssh/locomo_ca.pub</code>, tambahkan{' '}
              <code>TrustedUserCAKeys /etc/ssh/locomo_ca.pub</code> di <code>/etc/ssh/sshd_config</code>, lalu{' '}
              <code>sudo systemctl reload ssh</code>.
            </p>
          </div>
        ))}
      </section>

      {/* Modals */}
      {showTokModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={handleCreateToken}
            className="w-full max-w-lg rounded-2xl border border-slate-700 bg-slate-900 p-6 space-y-4"
          >
            <h3 className="text-sm font-semibold text-white">Terbitkan Agent Capability Token Baru</h3>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Nama Token</label>
                <input
                  required
                  value={tokName}
                  onChange={(e) => setTokName(e.target.value)}
                  placeholder="claude-locomo-id"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Harness Agen</label>
                <select
                  value={tokHarness}
                  onChange={(e) => setTokHarness(e.target.value)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                >
                  <option value="antigravity">antigravity</option>
                  <option value="claude">claude</option>
                  <option value="codex">codex</option>
                  <option value="opencode">opencode</option>
                  <option value="openclaw">openclaw</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Scope Section yang Diizinkan</label>
              <div className="flex flex-wrap gap-2">
                {sections.map((s) => {
                  const checked = tokSections.includes(s.id)
                  return (
                    <button
                      type="button"
                      key={s.id}
                      onClick={() =>
                        setTokSections(checked ? tokSections.filter((x) => x !== s.id) : [...tokSections, s.id])
                      }
                      className={`rounded-md px-2.5 py-1 text-xs border cursor-pointer ${
                        checked
                          ? 'border-teal-500 bg-teal-500/20 text-teal-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      {s.name}
                    </button>
                  )
                })}
              </div>
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Mode Akses yang Diizinkan</label>
              <div className="flex flex-wrap gap-1.5">
                {ALL_MODES.map((m) => {
                  const checked = tokModes.includes(m)
                  return (
                    <button
                      type="button"
                      key={m}
                      onClick={() => setTokModes(checked ? tokModes.filter((x) => x !== m) : [...tokModes, m])}
                      className={`rounded px-2 py-1 font-mono text-[11px] border cursor-pointer ${
                        checked
                          ? 'border-teal-500 bg-teal-500/20 text-teal-200'
                          : 'border-slate-700 bg-slate-950 text-slate-400'
                      }`}
                    >
                      {m}
                    </button>
                  )
                })}
              </div>
            </div>

            <div className="flex items-center justify-between gap-4">
              <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={tokHitl}
                  onChange={(e) => setTokHitl(e.target.checked)}
                />
                Wajib HITL Approval untuk environment prod
              </label>
              <div className="flex items-center gap-1.5 text-xs text-slate-300">
                <span>Berlaku</span>
                <input
                  type="number"
                  min={1}
                  max={365}
                  value={tokDays}
                  onChange={(e) => setTokDays(Number(e.target.value))}
                  className="w-16 rounded border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-white"
                />
                <span>hari</span>
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowTokModal(false)}
                className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs text-slate-300 cursor-pointer"
              >
                Batal
              </button>
              <button
                type="submit"
                className="rounded-lg bg-teal-600 hover:bg-teal-500 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
              >
                Terbitkan Token
              </button>
            </div>
          </form>
        </div>
      )}

      {showSessModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={handleStartSession}
            className="w-full max-w-md rounded-2xl border border-slate-700 bg-slate-900 p-6 space-y-4"
          >
            <h3 className="text-sm font-semibold text-white">Mulai Sesi Kerja SSH untuk Agen</h3>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Agent Token</label>
              <select
                required
                value={sessTokenId}
                onChange={(e) => setSessTokenId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                {tokens
                  .filter((t) => !t.revoked_at)
                  .map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.name} ({t.agent_harness})
                    </option>
                  ))}
              </select>
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Server Target (SSH Key / Credential)</label>
              <select
                required
                value={sessItemId}
                onChange={(e) => setSessItemId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
              >
                {serverItems.map((i) => (
                  <option key={i.id} value={i.id}>
                    {i.title} ({i.handle})
                  </option>
                ))}
              </select>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Policy Profile</label>
                <select
                  value={sessProfile}
                  onChange={(e) => setSessProfile(e.target.value as 'readonly_diag' | 'guarded_prod' | 'free_dev')}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                >
                  <option value="readonly_diag">readonly_diag (Baca Saja)</option>
                  <option value="guarded_prod">guarded_prod (Deploy/Artisan)</option>
                  <option value="free_dev">free_dev (Leluasa + Denylist)</option>
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Durasi (Menit)</label>
                <input
                  type="number"
                  min={5}
                  max={480}
                  value={sessMinutes}
                  onChange={(e) => setSessMinutes(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-white"
                />
              </div>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowSessModal(false)}
                className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs text-slate-300 cursor-pointer"
              >
                Batal
              </button>
              <button
                type="submit"
                className="rounded-lg bg-teal-600 hover:bg-teal-500 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
              >
                Aktifkan Sesi
              </button>
            </div>
          </form>
        </div>
      )}

      {showCaModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <form
            onSubmit={handleInitCa}
            className="w-full max-w-md rounded-2xl border border-slate-700 bg-slate-900 p-6 space-y-4"
          >
            <h3 className="text-sm font-semibold text-white">Inisialisasi OpenSSH CA (Ed25519)</h3>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Nama CA</label>
              <input
                required
                value={caName}
                onChange={(e) => setCaName(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-300 mb-1">Allowed Linux Principals (pisah koma)</label>
              <input
                required
                value={caPrincipals}
                onChange={(e) => setCaPrincipals(e.target.value)}
                placeholder="locomo-agent, deploy-user"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-white"
              />
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowCaModal(false)}
                className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs text-slate-300 cursor-pointer"
              >
                Batal
              </button>
              <button
                type="submit"
                className="rounded-lg bg-teal-600 hover:bg-teal-500 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
              >
                Generate CA Keypair
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  )
}
