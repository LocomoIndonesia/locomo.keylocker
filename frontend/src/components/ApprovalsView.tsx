import { Check, Clock, ShieldCheck, X } from 'lucide-react'
import { apiMutate } from '../api'

export interface HitlApprovalRecord {
  approval_id: string
  action_type: string
  actor_agent: string
  target_ref: string | null
  summary_json: Record<string, unknown>
  status: string
  expires_at: string
  decided_at: string | null
  created_at: string
}

interface ApprovalsViewProps {
  approvals: HitlApprovalRecord[]
  wsConnected: boolean
  onRefresh: () => Promise<void>
  onNotify: (msg: string) => void
}

export function ApprovalsView({ approvals, wsConnected, onRefresh, onNotify }: ApprovalsViewProps) {
  async function decide(id: string, decision: 'APPROVED' | 'DENIED') {
    try {
      await apiMutate('POST', `/api/ui/approvals/${id}/decide`, { decision })
      onNotify(`Permintaan HITL ${decision === 'APPROVED' ? 'DISETUJUI' : 'DITOLAK'}.`)
      await onRefresh()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal memproses keputusan HITL.')
    }
  }

  return (
    <div className="flex-1 overflow-auto p-6 space-y-5">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-white flex items-center gap-2">
            <ShieldCheck className="h-5 w-5 text-teal-400" /> Human-in-the-Loop (HITL) Approval Queue
          </h2>
          <p className="text-xs text-slate-400">
            Persetujuan 1-klik real-time sebelum agen AI mengakses server produksi, sesi SSH, atau deploy artefak.
          </p>
        </div>
        <span
          className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-[11px] font-medium ${
            wsConnected
              ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
              : 'bg-slate-800 text-slate-400'
          }`}
        >
          <span className={`h-2 w-2 rounded-full ${wsConnected ? 'bg-emerald-400' : 'bg-slate-500'}`} />
          {wsConnected ? 'Live WebSocket Connected' : 'Reconnecting...'}
        </span>
      </div>

      {approvals.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 p-10 text-center text-xs text-slate-500">
          Tidak ada permintaan approval saat ini. Ketika agen AI meminta akses `prod`, notifikasi akan muncul otomatis di sini.
        </div>
      ) : (
        <div className="space-y-3">
          {approvals.map((a) => (
            <div
              key={a.approval_id}
              className={`rounded-xl border p-4 space-y-3 ${
                a.status === 'PENDING'
                  ? 'border-amber-500/50 bg-amber-500/5'
                  : 'border-slate-800 bg-slate-900/50'
              }`}
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-teal-300">{a.action_type}</span>
                    <span className="text-xs text-slate-400">oleh {a.actor_agent}</span>
                    <span
                      className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        a.status === 'PENDING'
                          ? 'bg-amber-500/20 text-amber-200'
                          : a.status === 'APPROVED'
                            ? 'bg-emerald-500/15 text-emerald-300'
                            : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {a.status}
                    </span>
                  </div>
                  <p className="font-mono text-xs text-slate-300 mt-1">{a.target_ref || '—'}</p>
                </div>

                {a.status === 'PENDING' ? (
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void decide(a.approval_id, 'DENIED')}
                      className="inline-flex items-center gap-1 rounded-lg border border-rose-500/40 bg-rose-500/10 hover:bg-rose-500/20 px-3 py-1.5 text-xs font-medium text-rose-200 cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" /> Tolak
                    </button>
                    <button
                      type="button"
                      onClick={() => void decide(a.approval_id, 'APPROVED')}
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-600 hover:bg-emerald-500 px-3.5 py-1.5 text-xs font-medium text-white cursor-pointer"
                    >
                      <Check className="h-3.5 w-3.5" /> Setujui
                    </button>
                  </div>
                ) : (
                  <span className="inline-flex items-center gap-1 text-[11px] text-slate-500">
                    <Clock className="h-3 w-3" /> {new Date(a.created_at).toLocaleString()}
                  </span>
                )}
              </div>

              <pre className="rounded-lg border border-slate-800 bg-slate-950 p-3 font-mono text-[11px] text-slate-300 overflow-auto">
                {JSON.stringify(a.summary_json, null, 2)}
              </pre>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}
