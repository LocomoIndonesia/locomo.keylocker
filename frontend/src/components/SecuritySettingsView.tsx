import { FormEvent, useState } from 'react'
import { KeyRound } from 'lucide-react'
import { apiMutate } from '../api'

interface SecuritySettingsViewProps {
  onNotify: (msg: string) => void
}

export function SecuritySettingsView({ onNotify }: SecuritySettingsViewProps) {
  const [currentPassphrase, setCurrentPassphrase] = useState('')
  const [newPassphrase, setNewPassphrase] = useState('')
  const [confirmPassphrase, setConfirmPassphrase] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function handleRotate(e: FormEvent) {
    e.preventDefault()
    setError(null)
    if (newPassphrase.length < 12) {
      setError('Master Passphrase baru minimal 12 karakter.')
      return
    }
    if (newPassphrase !== confirmPassphrase) {
      setError('Konfirmasi Master Passphrase baru tidak cocok.')
      return
    }
    setBusy(true)
    try {
      const res = await apiMutate<{ key_version: number }>('POST', '/api/ui/passphrase/rotate', {
        current_passphrase: currentPassphrase,
        new_passphrase: newPassphrase,
      })
      setCurrentPassphrase('')
      setNewPassphrase('')
      setConfirmPassphrase('')
      onNotify(`Master Passphrase berhasil dirotasi ke key_version v${res.key_version} (tanpa re-encrypt item).`)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal merotasi passphrase.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="flex-1 overflow-auto p-6">
      <div className="max-w-lg rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-base font-semibold text-white mb-1">Rotasi Master Passphrase</h2>
        <p className="text-xs text-slate-400 mb-5">
          Menggunakan 3-Tier Envelope Encryption: rotasi hanya membungkus ulang Vault Root Key (VRK) dengan salt Argon2id baru tanpa perlu mengenkripsi ulang seluruh item atau file.
        </p>

        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {error}
          </div>
        )}

        <form onSubmit={handleRotate} className="space-y-4">
          <div>
            <label className="block text-xs text-slate-300 mb-1">Master Passphrase Saat Ini</label>
            <input
              type="password"
              required
              autoComplete="current-password"
              value={currentPassphrase}
              onChange={(e) => setCurrentPassphrase(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Master Passphrase Baru (min 12 karakter)</label>
            <input
              type="password"
              required
              autoComplete="new-password"
              value={newPassphrase}
              onChange={(e) => setNewPassphrase(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
            />
          </div>
          <div>
            <label className="block text-xs text-slate-300 mb-1">Konfirmasi Master Passphrase Baru</label>
            <input
              type="password"
              required
              autoComplete="new-password"
              value={confirmPassphrase}
              onChange={(e) => setConfirmPassphrase(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="inline-flex items-center gap-2 rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-50 px-4 py-2 text-sm font-medium text-white cursor-pointer"
          >
            <KeyRound className="h-4 w-4" />
            {busy ? 'Merotasi VRK...' : 'Rotasi Master Passphrase'}
          </button>
        </form>
      </div>
    </div>
  )
}
