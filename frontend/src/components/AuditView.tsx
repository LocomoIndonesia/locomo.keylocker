import { useEffect, useState } from 'react'
import { CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react'
import { apiGet, apiMutate } from '../api'
import { AuditLogEntry } from '../types'

export function AuditView() {
  const [logs, setLogs] = useState<AuditLogEntry[]>([])
  const [loading, setLoading] = useState(true)
  const [verifyRes, setVerifyRes] = useState<{ valid: boolean; checked_records: number; detail: string } | null>(null)
  const [verifying, setVerifying] = useState(false)

  async function loadLogs() {
    setLoading(true)
    try {
      const data = await apiGet<{ logs: AuditLogEntry[] }>('/api/ui/audit?limit=150')
      setLogs(data.logs)
    } finally {
      setLoading(false)
    }
  }

  async function handleVerify() {
    setVerifying(true)
    try {
      const res = await apiMutate<{ valid: boolean; checked_records: number; detail: string }>(
        'POST',
        '/api/ui/audit/verify',
      )
      setVerifyRes(res)
    } finally {
      setVerifying(false)
    }
  }

  useEffect(() => {
    void loadLogs()
  }, [])

  return (
    <div className="flex-1 flex flex-col overflow-hidden p-6">
      <div className="flex flex-wrap items-center justify-between gap-4 mb-5">
        <div>
          <h2 className="text-lg font-semibold text-white">Append-Only Hash-Chained Audit Log</h2>
          <p className="text-xs text-slate-400">
            Setiap entri diikat SHA-256 ke entri sebelumnya (OWASP MCP08) dan secara struktural tidak menyimpan nilai rahasia.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => void loadLogs()}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 px-3 py-2 text-xs text-slate-200 cursor-pointer"
          >
            <RefreshCw className="h-3.5 w-3.5" /> Refresh
          </button>
          <button
            type="button"
            onClick={() => void handleVerify()}
            disabled={verifying}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-50 px-3.5 py-2 text-xs font-medium text-white cursor-pointer"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {verifying ? 'Memverifikasi...' : 'Verifikasi Integritas Chain'}
          </button>
        </div>
      </div>

      {verifyRes && (
        <div
          className={`mb-4 flex items-center gap-2.5 rounded-xl border px-4 py-3 text-sm ${
            verifyRes.valid
              ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
              : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
          }`}
        >
          {verifyRes.valid ? <CheckCircle2 className="h-4 w-4 shrink-0" /> : <ShieldAlert className="h-4 w-4 shrink-0" />}
          <span>{verifyRes.detail}</span>
        </div>
      )}

      <div className="flex-1 overflow-auto rounded-xl border border-slate-800 bg-slate-900/50">
        <table className="w-full text-left text-xs">
          <thead className="sticky top-0 bg-slate-900 border-b border-slate-800 text-slate-400">
            <tr>
              <th className="px-4 py-3">#</th>
              <th className="px-4 py-3">Waktu</th>
              <th className="px-4 py-3">Aktor</th>
              <th className="px-4 py-3">Aksi</th>
              <th className="px-4 py-3">Target</th>
              <th className="px-4 py-3">Hasil</th>
              <th className="px-4 py-3">Entry Hash (SHA-256)</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {loading ? (
              <tr>
                <td colSpan={7} className="px-4 py-8 text-center text-slate-500">
                  Memuat audit log...
                </td>
              </tr>
            ) : (
              logs.map((log) => (
                <tr key={log.seq_id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5 font-mono text-slate-400">{log.seq_id}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">
                    {new Date(log.timestamp).toLocaleString()}
                  </td>
                  <td className="px-4 py-2.5 text-slate-300">
                    <span className="text-slate-500">{log.actor_type}/</span>
                    {log.actor_id}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-teal-300">{log.action}</td>
                  <td className="px-4 py-2.5 font-mono text-slate-300">{log.target_handle || '—'}</td>
                  <td className="px-4 py-2.5">
                    <span
                      className={`inline-block rounded-full px-2 py-0.5 text-[10px] font-medium ${
                        log.result === 'OK'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/15 text-rose-300'
                      }`}
                    >
                      {log.result}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500">
                    {log.entry_hash.slice(0, 16)}…
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
