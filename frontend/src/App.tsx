import { FormEvent, useCallback, useEffect, useRef, useState } from 'react'
import {
  Bell,
  FileCode2,
  Folder,
  FolderPlus,
  KeyRound,
  Lock,
  Paperclip,
  Plus,
  Rocket,
  ScrollText,
  Search,
  Settings,
  Shield,
  Terminal,
  X,
} from 'lucide-react'
import { apiGet, apiMutate, clearCsrfToken, ensureCsrfToken } from './api'
import { ApprovalsView, HitlApprovalRecord } from './components/ApprovalsView'
import { AuditView } from './components/AuditView'
import { DeploymentsLeasesView } from './components/DeploymentsLeasesView'
import { ItemDetailDrawer } from './components/ItemDetailDrawer'
import { ItemModal } from './components/ItemModal'
import { SecuritySettingsView } from './components/SecuritySettingsView'
import { TokensSessionsView } from './components/TokensSessionsView'
import { UnlockScreen } from './components/UnlockScreen'
import {
  EnvironmentType,
  ITEM_TYPE_META,
  ItemType,
  VaultItemDetail,
  VaultItemMeta,
  VaultSection,
  VaultStatus,
} from './types'

type ActiveTab = 'vault' | 'tokens' | 'deploy' | 'approvals' | 'audit' | 'security'

export default function App() {
  const [status, setStatus] = useState<VaultStatus | null>(null)
  const [tab, setTab] = useState<ActiveTab>('vault')
  const [sections, setSections] = useState<VaultSection[]>([])
  const [items, setItems] = useState<VaultItemMeta[]>([])
  const [approvals, setApprovals] = useState<HitlApprovalRecord[]>([])
  const [wsConnected, setWsConnected] = useState(false)
  const [selectedSection, setSelectedSection] = useState<string>('')
  const [filterEnv, setFilterEnv] = useState<string>('')
  const [filterType, setFilterType] = useState<string>('')
  const [searchQuery, setSearchQuery] = useState('')

  const [selectedMeta, setSelectedMeta] = useState<VaultItemMeta | null>(null)
  const [revealedDetail, setRevealedDetail] = useState<VaultItemDetail | null>(null)
  const [revealing, setRevealing] = useState(false)

  const [itemModalMode, setItemModalMode] = useState<'create' | 'edit' | 'import_env' | null>(null)
  const [showSectionModal, setShowSectionModal] = useState(false)
  const [newSecName, setNewSecName] = useState('')
  const [newSecSlug, setNewSecSlug] = useState('')
  const [newSecProject, setNewSecProject] = useState('')
  const [toast, setToast] = useState<string | null>(null)

  const searchInputRef = useRef<HTMLInputElement>(null)

  const notify = useCallback((msg: string) => {
    setToast(msg)
    window.setTimeout(() => {
      setToast((curr) => (curr === msg ? null : curr))
    }, 4000)
  }, [])

  const loadStatus = useCallback(async () => {
    await ensureCsrfToken()
    const st = await apiGet<VaultStatus>('/api/ui/status')
    setStatus(st)
    return st
  }, [])

  const loadVaultData = useCallback(async () => {
    const [secData, itemData] = await Promise.all([
      apiGet<{ sections: VaultSection[] }>('/api/ui/sections'),
      apiGet<{ items: VaultItemMeta[] }>(
        `/api/ui/items?${new URLSearchParams({
          ...(selectedSection ? { section_id: selectedSection } : {}),
          ...(filterEnv ? { environment: filterEnv } : {}),
          ...(filterType ? { item_type: filterType } : {}),
          ...(searchQuery.trim() ? { q: searchQuery.trim() } : {}),
        }).toString()}`,
      ),
    ])
    setSections(secData.sections)
    setItems(itemData.items)
  }, [selectedSection, filterEnv, filterType, searchQuery])

  const loadApprovals = useCallback(async () => {
    const data = await apiGet<{ approvals: HitlApprovalRecord[] }>('/api/ui/approvals')
    setApprovals(data.approvals)
  }, [])

  useEffect(() => {
    void loadStatus()
  }, [loadStatus])

  useEffect(() => {
    if (status?.unlocked && status?.authenticated) {
      void loadVaultData()
      void loadApprovals()
    }
  }, [status?.unlocked, status?.authenticated, loadVaultData, loadApprovals])

  // Real-time WebSocket for live HITL Approval popups
  useEffect(() => {
    if (!status?.unlocked || !status?.authenticated) return
    const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const ws = new WebSocket(`${wsProto}//${window.location.host}/api/ui/ws/events`)
    ws.onopen = () => setWsConnected(true)
    ws.onclose = () => setWsConnected(false)
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data) as { event?: string; data?: { action_type?: string } }
        if (msg.event === 'approval_created') {
          notify(`Permintaan HITL baru: ${msg.data?.action_type || 'Aksi Sensitif'} — cek tab Approval!`)
          void loadApprovals()
        } else if (msg.event === 'approval_decided') {
          void loadApprovals()
        }
      } catch {
        // ignore non-json frames
      }
    }
    return () => ws.close()
  }, [status?.unlocked, status?.authenticated, loadApprovals, notify])

  // Keyboard shortcut Ctrl+K / Cmd+K for instant search
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setTab('vault')
        searchInputRef.current?.focus()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [])

  async function handleLockNow() {
    try {
      await apiMutate('POST', '/api/ui/lock')
    } finally {
      clearCsrfToken()
      setSections([])
      setItems([])
      setSelectedMeta(null)
      setRevealedDetail(null)
      // Trigger clean state reload per secure session lifecycle
      window.location.href = '/'
    }
  }

  async function handleRevealItem(item: VaultItemMeta) {
    setRevealing(true)
    try {
      const detail = await apiMutate<VaultItemDetail>('POST', `/api/ui/items/${item.id}/reveal`)
      setRevealedDetail(detail)
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Gagal mendekripsi item.')
    } finally {
      setRevealing(false)
    }
  }

  async function handleCreateSection(e: FormEvent) {
    e.preventDefault()
    try {
      const slug =
        newSecSlug.trim() ||
        newSecName
          .trim()
          .toLowerCase()
          .replace(/[^a-z0-9]+/g, '-')
          .replace(/^-|-$/g, '')
      await apiMutate('POST', '/api/ui/sections', {
        name: newSecName.trim(),
        slug,
        project_code: newSecProject.trim() || null,
      })
      setNewSecName('')
      setNewSecSlug('')
      setNewSecProject('')
      setShowSectionModal(false)
      notify('Section baru berhasil dibuat dengan Section Key AES-256 terpisah.')
      await loadVaultData()
    } catch (err) {
      notify(err instanceof Error ? err.message : 'Gagal membuat section.')
    }
  }

  if (!status) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400 text-sm">
        Menghubungkan ke Locomo KeyLocker...
      </div>
    )
  }

  if (!status.initialized || !status.unlocked || !status.authenticated) {
    return (
      <UnlockScreen
        initialized={status.initialized}
        onUnlocked={async () => {
          const st = await loadStatus()
          if (st.unlocked && st.authenticated) {
            await loadVaultData()
          }
        }}
      />
    )
  }

  return (
    <div className="h-screen flex flex-col bg-slate-950 text-slate-100 overflow-hidden">
      {/* Top Bar */}
      <header className="h-14 shrink-0 border-b border-slate-800 bg-slate-900/80 px-4 flex items-center justify-between gap-4">
        <div className="flex items-center gap-3">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-teal-500/15 text-teal-400 border border-teal-500/30">
            <Shield className="h-4 w-4" />
          </div>
          <span className="font-semibold text-sm text-white tracking-tight">Locomo KeyLocker</span>
          <nav className="ml-4 flex items-center gap-1">
            {(
              [
                ['vault', 'Brankas', KeyRound],
                ['tokens', 'Token & SSH', Terminal],
                ['deploy', 'Deploy & Leases', Rocket],
                ['approvals', 'Approval HITL', Bell],
                ['audit', 'Audit Log', ScrollText],
                ['security', 'Keamanan', Settings],
              ] as const
            ).map(([id, label, Icon]) => {
              const pendingCount = id === 'approvals' ? approvals.filter((a) => a.status === 'PENDING').length : 0
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setTab(id)}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium transition cursor-pointer ${
                    tab === id
                      ? 'bg-teal-500/15 text-teal-300 border border-teal-500/30'
                      : 'text-slate-400 hover:bg-slate-800 hover:text-slate-100'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                  {pendingCount > 0 && (
                    <span className="ml-0.5 rounded-full bg-amber-500 px-1.5 py-0.2 text-[10px] font-bold text-slate-950">
                      {pendingCount}
                    </span>
                  )}
                </button>
              )
            })}
          </nav>
        </div>

        <div className="flex items-center gap-3">
          <span className="hidden sm:inline text-[11px] font-mono text-slate-400">
            VRK v{status.key_version} • Auto-lock {Math.ceil(status.idle_remaining_seconds / 60)}m
          </span>
          <button
            type="button"
            onClick={() => void handleLockNow()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-3 py-1.5 text-xs font-medium text-rose-200 cursor-pointer"
          >
            <Lock className="h-3.5 w-3.5" />
            Lock Vault Now
          </button>
        </div>
      </header>

      {/* Main Content */}
      <div className="flex-1 flex overflow-hidden">
        {tab === 'tokens' ? (
          <TokensSessionsView sections={sections} items={items} onNotify={notify} />
        ) : tab === 'deploy' ? (
          <DeploymentsLeasesView onNotify={notify} />
        ) : tab === 'approvals' ? (
          <ApprovalsView
            approvals={approvals}
            wsConnected={wsConnected}
            onRefresh={loadApprovals}
            onNotify={notify}
          />
        ) : tab === 'audit' ? (
          <AuditView />
        ) : tab === 'security' ? (
          <SecuritySettingsView onNotify={notify} />
        ) : (
          <>
            {/* Left Sidebar: Sections & Filters */}
            <aside className="w-64 shrink-0 border-r border-slate-800 bg-slate-900/40 flex flex-col overflow-auto p-3 space-y-5">
              <div>
                <div className="flex items-center justify-between px-2 mb-2">
                  <span className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                    Sections
                  </span>
                  <button
                    type="button"
                    onClick={() => setShowSectionModal(true)}
                    className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-teal-300 cursor-pointer"
                    title="Buat Section Baru"
                  >
                    <FolderPlus className="h-3.5 w-3.5" />
                  </button>
                </div>
                <div className="space-y-0.5">
                  <button
                    type="button"
                    onClick={() => setSelectedSection('')}
                    className={`w-full flex items-center justify-between rounded-lg px-2.5 py-2 text-xs transition cursor-pointer ${
                      selectedSection === ''
                        ? 'bg-slate-800 text-white font-medium'
                        : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                    }`}
                  >
                    <span className="flex items-center gap-2">
                      <Shield className="h-3.5 w-3.5 text-teal-400" /> Semua Item
                    </span>
                    <span className="font-mono text-[10px] text-slate-500">
                      {sections.reduce((acc, s) => acc + s.item_count, 0)}
                    </span>
                  </button>
                  {sections.map((sec) => (
                    <button
                      key={sec.id}
                      type="button"
                      onClick={() => setSelectedSection(sec.id)}
                      className={`w-full flex items-center justify-between rounded-lg px-2.5 py-2 text-xs transition cursor-pointer ${
                        selectedSection === sec.id
                          ? 'bg-slate-800 text-white font-medium'
                          : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                      }`}
                    >
                      <span className="flex items-center gap-2 truncate">
                        <Folder className="h-3.5 w-3.5 shrink-0 text-slate-500" />
                        <span className="truncate">{sec.name}</span>
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">{sec.item_count}</span>
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-2 px-1">
                <span className="block px-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Environment
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {(['', 'prod', 'staging', 'dev', 'personal'] as ('' | EnvironmentType)[]).map((env) => (
                    <button
                      key={env || 'all'}
                      type="button"
                      onClick={() => setFilterEnv(env)}
                      className={`rounded-md px-2 py-1 text-[11px] cursor-pointer ${
                        filterEnv === env
                          ? 'bg-teal-500/20 text-teal-300 border border-teal-500/40'
                          : 'bg-slate-900 text-slate-400 border border-slate-800 hover:text-slate-200'
                      }`}
                    >
                      {env || 'Semua'}
                    </button>
                  ))}
                </div>
              </div>

              <div className="space-y-1.5 px-1">
                <span className="block px-1 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  Tipe Rahasia
                </span>
                <select
                  value={filterType}
                  onChange={(e) => setFilterType(e.target.value)}
                  className="w-full rounded-lg border border-slate-800 bg-slate-950 px-2.5 py-1.5 text-xs text-slate-200 focus:border-teal-500 focus:outline-none"
                >
                  <option value="">Semua Tipe</option>
                  {(Object.keys(ITEM_TYPE_META) as ItemType[]).map((t) => (
                    <option key={t} value={t}>
                      {ITEM_TYPE_META[t].label}
                    </option>
                  ))}
                </select>
              </div>
            </aside>

            {/* Center List */}
            <main className="flex-1 flex flex-col overflow-hidden">
              <div className="p-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
                <div className="relative flex-1 min-w-[220px] max-w-md">
                  <Search className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                  <input
                    ref={searchInputRef}
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Cari judul, handle lkl://, atau layanan (Ctrl+K)..."
                    className="w-full rounded-lg border border-slate-800 bg-slate-900 pl-9 pr-3 py-2 text-xs text-white placeholder-slate-500 focus:border-teal-500 focus:outline-none"
                  />
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => setItemModalMode('import_env')}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-slate-200 cursor-pointer"
                  >
                    <FileCode2 className="h-3.5 w-3.5 text-teal-400" />
                    Import .env
                  </button>
                  <button
                    type="button"
                    onClick={() => setItemModalMode('create')}
                    className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 px-3.5 py-2 text-xs font-medium text-white cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" />
                    Tambah Rahasia
                  </button>
                </div>
              </div>

              <div className="flex-1 overflow-auto p-4 space-y-2">
                {items.length === 0 ? (
                  <div className="rounded-2xl border border-dashed border-slate-800 p-10 text-center space-y-2">
                    <KeyRound className="h-8 w-8 text-slate-600 mx-auto" />
                    <p className="text-sm text-slate-300 font-medium">Brankas masih kosong di filter ini</p>
                    <p className="text-xs text-slate-500">
                      Tambahkan kredensial server, SSH key, API key, file `.env`, kontak, atau dokumen pribadi Anda.
                    </p>
                  </div>
                ) : (
                  items.map((item) => {
                    const active = selectedMeta?.id === item.id
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => {
                          setSelectedMeta(item)
                          setRevealedDetail(null)
                        }}
                        className={`w-full text-left rounded-xl border p-3.5 transition cursor-pointer ${
                          active
                            ? 'border-teal-500/60 bg-teal-500/10'
                            : 'border-slate-800/80 bg-slate-900/50 hover:border-slate-700 hover:bg-slate-900'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="min-w-0">
                            <div className="flex items-center gap-2">
                              <span className="font-medium text-sm text-white truncate">{item.title}</span>
                              <span
                                className={`rounded px-1.5 py-0.5 text-[10px] font-medium uppercase ${
                                  item.environment === 'prod'
                                    ? 'bg-rose-500/15 text-rose-300'
                                    : item.environment === 'staging'
                                      ? 'bg-amber-500/15 text-amber-300'
                                      : 'bg-slate-800 text-slate-300'
                                }`}
                              >
                                {item.environment}
                              </span>
                            </div>
                            <p className="font-mono text-[11px] text-teal-400/90 truncate mt-0.5">{item.handle}</p>
                          </div>
                          <div className="flex items-center gap-2 shrink-0 text-[11px] text-slate-500">
                            {item.file_count > 0 && (
                              <span className="inline-flex items-center gap-1 rounded bg-slate-800 px-1.5 py-0.5 text-slate-300">
                                <Paperclip className="h-3 w-3" /> {item.file_count}
                              </span>
                            )}
                            <span>{ITEM_TYPE_META[item.item_type].label}</span>
                          </div>
                        </div>
                      </button>
                    )
                  })
                )}
              </div>
            </main>

            {/* Right Detail Drawer */}
            {selectedMeta && (
              <ItemDetailDrawer
                meta={selectedMeta}
                detail={revealedDetail}
                revealing={revealing}
                onReveal={() => handleRevealItem(selectedMeta)}
                onEdit={() => setItemModalMode('edit')}
                onDeleted={async () => {
                  setSelectedMeta(null)
                  setRevealedDetail(null)
                  await loadVaultData()
                }}
                onFilesChanged={async () => {
                  await loadVaultData()
                  await handleRevealItem(selectedMeta)
                }}
                onNotify={notify}
              />
            )}
          </>
        )}
      </div>

      {/* Create / Edit / Import .env Modal */}
      {itemModalMode && (
        <ItemModal
          sections={sections}
          defaultSectionId={selectedSection || sections[0]?.id || ''}
          editingItem={itemModalMode === 'edit' ? revealedDetail : null}
          mode={itemModalMode}
          onClose={() => setItemModalMode(null)}
          onSaved={async () => {
            notify('Item terenkripsi berhasil disimpan.')
            await loadVaultData()
            if (itemModalMode === 'edit' && selectedMeta) {
              await handleRevealItem(selectedMeta)
            }
          }}
        />
      )}

      {/* New Section Modal */}
      {showSectionModal && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
          <div className="w-full max-w-md rounded-2xl border border-slate-700 bg-slate-900 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-semibold text-white">Buat Section / Kategori Baru</h3>
              <button
                type="button"
                onClick={() => setShowSectionModal(false)}
                className="p-1 text-slate-400 hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <form onSubmit={handleCreateSection} className="space-y-3">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Nama Section</label>
                <input
                  required
                  value={newSecName}
                  onChange={(e) => setNewSecName(e.target.value)}
                  placeholder="mis. Locomo.id Production"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Slug (opsional, otomatis dari nama)</label>
                <input
                  value={newSecSlug}
                  onChange={(e) => setNewSecSlug(e.target.value)}
                  placeholder="locomo-id-prod"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-teal-300 focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Kode Proyek Locomo (opsional)</label>
                <input
                  value={newSecProject}
                  onChange={(e) => setNewSecProject(e.target.value)}
                  placeholder="locomo.id"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowSectionModal(false)}
                  className="rounded-lg border border-slate-700 px-3.5 py-1.5 text-xs text-slate-300 cursor-pointer"
                >
                  Batal
                </button>
                <button
                  type="submit"
                  className="rounded-lg bg-teal-600 hover:bg-teal-500 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
                >
                  Buat Section
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      {/* Toast Notification */}
      {toast && (
        <div className="fixed bottom-5 right-5 z-50 rounded-xl border border-teal-500/40 bg-slate-900/95 px-4 py-2.5 text-xs text-teal-200 shadow-2xl">
          {toast}
        </div>
      )}
    </div>
  )
}
