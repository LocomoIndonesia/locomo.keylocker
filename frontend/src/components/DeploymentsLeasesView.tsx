import { useEffect, useState } from 'react'
import { Clock, Flame, PackageCheck, RefreshCw, Rocket } from 'lucide-react'
import { apiGet, apiMutate } from '../api'

interface DeployJobRecord {
  job_id: string
  artifact_id: string
  project_code: string
  archive_format: string
  sha256_archive: string
  file_count: number
  size_bytes: number
  target_title: string
  target_handle: string
  strategy: string
  status: string
  sanitized_log: string
  created_at: string
  finished_at: string | null
}

interface ArtifactRecord {
  artifact_id: string
  project_code: string
  archive_format: string
  sha256_archive: string
  size_bytes: number
  file_count: number
  status: string
  expires_at: string
  created_at: string
}

interface LeaseRecord {
  lease_id: string
  token_name: string
  agent_harness: string
  item_title: string
  item_handle: string
  lease_type: string
  ephemeral_path: string | null
  status: string
  ttl_seconds: number
  expires_at: string
  purged_at: string | null
}

interface DeploymentsLeasesViewProps {
  onNotify: (msg: string) => void
}

export function DeploymentsLeasesView({ onNotify }: DeploymentsLeasesViewProps) {
  const [jobs, setJobs] = useState<DeployJobRecord[]>([])
  const [artifacts, setArtifacts] = useState<ArtifactRecord[]>([])
  const [leases, setLeases] = useState<LeaseRecord[]>([])
  const [expandedLogId, setExpandedLogId] = useState<string | null>(null)

  async function loadAll() {
    const [depRes, leaseRes] = await Promise.all([
      apiGet<{ jobs: DeployJobRecord[]; artifacts: ArtifactRecord[] }>('/api/ui/deployments'),
      apiGet<{ leases: LeaseRecord[] }>('/api/ui/leases'),
    ])
    setJobs(depRes.jobs)
    setArtifacts(depRes.artifacts)
    setLeases(leaseRes.leases)
  }

  useEffect(() => {
    void loadAll()
  }, [])

  async function purgeLeaseNow(leaseId: string) {
    try {
      await apiMutate('POST', `/api/ui/leases/${leaseId}/revoke`)
      onNotify('Ephemeral tmpfs lease di-zero-fill & dimusnahkan sekarang.')
      await loadAll()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal menghapus lease.')
    }
  }

  return (
    <div className="flex-1 overflow-auto p-6 space-y-8">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-white flex items-center gap-2">
            <Rocket className="h-5 w-5 text-teal-400" /> Zero-Mount Deployments & Ephemeral RAM Leases
          </h2>
          <p className="text-xs text-slate-400">
            Pantau paket Sealed Artifact (anti Zip-Slip/`.env` lokal), riwayat deploy 4 strategi, dan file temporer `tmpfs` (TTL Reaper 10s).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void loadAll()}
          className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-slate-200 cursor-pointer"
        >
          <RefreshCw className="h-3.5 w-3.5" /> Refresh
        </button>
      </div>

      {/* Active & Recent Ephemeral tmpfs Leases */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Clock className="h-4 w-4 text-amber-400" /> Ephemeral `tmpfs` Leases (RAM-Only + Auto-Purge)
        </h3>
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900 border-b border-slate-800 text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Agen</th>
                <th className="px-4 py-2.5">Secret Handle</th>
                <th className="px-4 py-2.5">RAM Path</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5">TTL / Expired</th>
                <th className="px-4 py-2.5 text-right">Aksi</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {leases.length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-500">
                    Tidak ada ephemeral file lease aktif.
                  </td>
                </tr>
              ) : (
                leases.map((l) => (
                  <tr key={l.lease_id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5 text-slate-200">
                      {l.token_name} <span className="text-slate-500">({l.agent_harness})</span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-teal-300">{l.item_handle}</td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">{l.ephemeral_path || '—'}</td>
                    <td className="px-4 py-2.5">
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                          l.status === 'ACTIVE'
                            ? 'bg-amber-500/20 text-amber-200'
                            : 'bg-slate-800 text-slate-400'
                        }`}
                      >
                        {l.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-400">
                      {l.ttl_seconds}s ({new Date(l.expires_at).toLocaleTimeString()})
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      {l.status === 'ACTIVE' && (
                        <button
                          type="button"
                          onClick={() => void purgeLeaseNow(l.lease_id)}
                          className="inline-flex items-center gap-1 rounded bg-rose-600 hover:bg-rose-500 px-2.5 py-1 text-[11px] font-medium text-white cursor-pointer"
                        >
                          <Flame className="h-3 w-3" /> Purge Now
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

      {/* Deployment Jobs */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <PackageCheck className="h-4 w-4 text-teal-400" /> Deployment Jobs ({jobs.length}) & Staged Artifacts ({artifacts.length})
        </h3>
        {jobs.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
            Belum ada deployment job. Gunakan <code>lkl push</code> & <code>lkl deploy</code> atau MCP <code>keylocker_deploy_artifact</code>.
          </div>
        ) : (
          <div className="space-y-3">
            {jobs.map((j) => (
              <div key={j.job_id} className="rounded-xl border border-slate-800 bg-slate-900/60 p-4 space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="font-semibold text-sm text-white">{j.project_code}</span>
                      <span className="font-mono text-[11px] text-teal-300">{j.strategy}</span>
                      <span
                        className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                          j.status === 'SUCCESS'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : j.status === 'PENDING_HITL'
                              ? 'bg-amber-500/20 text-amber-200'
                              : 'bg-rose-500/15 text-rose-300'
                        }`}
                      >
                        {j.status}
                      </span>
                    </div>
                    <p className="font-mono text-[11px] text-slate-400 mt-0.5">
                      Target: {j.target_handle} • {j.file_count} file ({(j.size_bytes / 1024).toFixed(1)} KB) • sha256:{j.sha256_archive.slice(0, 14)}…
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => setExpandedLogId(expandedLogId === j.job_id ? null : j.job_id)}
                    className="rounded border border-slate-700 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800 cursor-pointer"
                  >
                    {expandedLogId === j.job_id ? 'Sembunyikan Log' : 'Lihat Sanitized Log'}
                  </button>
                </div>
                {expandedLogId === j.job_id && (
                  <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300 overflow-auto max-h-64">
                    {j.sanitized_log || '(belum ada output)'}
                  </pre>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  )
}
