import { FormEvent, useState } from 'react'
import { KeyRound, Lock, ShieldCheck } from 'lucide-react'
import { apiMutate } from '../api'

interface UnlockScreenProps {
  initialized: boolean
  onUnlocked: () => Promise<void>
}

export function UnlockScreen({ initialized, onUnlocked }: UnlockScreenProps) {
  const [passphrase, setPassphrase] = useState('')
  const [confirmPass, setConfirmPass] = useState('')
  const [autoLockMinutes, setAutoLockMinutes] = useState(120)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)

    if (!initialized) {
      if (passphrase.length < 12) {
        setError('Master Passphrase minimal 12 karakter.')
        return
      }
      if (passphrase !== confirmPass) {
        setError('Konfirmasi Master Passphrase tidak cocok.')
        return
      }
    }

    setBusy(true)
    try {
      if (!initialized) {
        await apiMutate('POST', '/api/ui/setup', {
          passphrase,
          auto_lock_minutes: autoLockMinutes,
        })
      } else {
        await apiMutate('POST', '/api/ui/unlock', { passphrase })
      }
      setPassphrase('')
      setConfirmPass('')
      await onUnlocked()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal membuka brankas.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6 bg-slate-950">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/90 p-8 shadow-2xl">
        <div className="flex items-center gap-3 mb-6">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl bg-teal-500/15 text-teal-400 border border-teal-500/30">
            {initialized ? <Lock className="h-5 w-5" /> : <ShieldCheck className="h-5 w-5" />}
          </div>
          <div>
            <h1 className="text-lg font-semibold text-white">Locomo KeyLocker</h1>
            <p className="text-xs text-slate-400">
              {initialized
                ? 'Zero-Knowledge Vault • Masukkan Master Passphrase untuk membuka'
                : 'Inisialisasi Brankas Utama Baru (Argon2id + AES-256-GCM)'}
            </p>
          </div>
        </div>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-sm text-rose-200">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">
              Master Passphrase
            </label>
            <input
              type="password"
              autoFocus
              required
              autoComplete={initialized ? 'current-password' : 'new-password'}
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder={initialized ? 'Masukkan Master Passphrase...' : 'Minimal 12 karakter kuat...'}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-teal-500 focus:outline-none focus:ring-1 focus:ring-teal-500"
            />
            {!initialized && (
              <p className="mt-1 text-[11px] text-slate-400">
                Panjang saat ini: <span className={passphrase.length >= 12 ? 'text-teal-400' : 'text-amber-400'}>{passphrase.length}</span> / min 12 karakter. Passphrase ini tidak pernah disimpan di server.
              </p>
            )}
          </div>

          {!initialized && (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Konfirmasi Master Passphrase
                </label>
                <input
                  type="password"
                  required
                  autoComplete="new-password"
                  value={confirmPass}
                  onChange={(e) => setConfirmPass(e.target.value)}
                  placeholder="Ketik ulang Master Passphrase..."
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2.5 text-sm text-white placeholder-slate-500 focus:border-teal-500 focus:outline-none focus:ring-1 focus:ring-teal-500"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Auto-Lock Idle (Menit)
                </label>
                <input
                  type="number"
                  min={1}
                  max={1440}
                  value={autoLockMinutes}
                  onChange={(e) => setAutoLockMinutes(Number(e.target.value))}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
                />
              </div>
            </>
          )}

          <button
            type="submit"
            disabled={busy}
            className="w-full flex items-center justify-center gap-2 rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-50 px-4 py-2.5 text-sm font-medium text-white transition cursor-pointer"
          >
            <KeyRound className="h-4 w-4" />
            {busy ? 'Memproses Argon2id...' : initialized ? 'Buka Brankas (Unlock)' : 'Buat & Buka Brankas'}
          </button>
        </form>

        <div className="mt-6 pt-4 border-t border-slate-800 text-[11px] text-slate-500 flex items-center justify-between">
          <span>Localhost-Only • Zero CDN</span>
          <span>AD-017 Security Plane</span>
        </div>
      </div>
    </div>
  )
}
