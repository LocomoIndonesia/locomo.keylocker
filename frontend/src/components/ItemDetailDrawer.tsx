import { DragEvent, useState } from 'react'
import { Copy, Download, Eye, EyeOff, FileLock2, LockOpen, Pencil, Trash2, Upload } from 'lucide-react'
import { apiMutate, apiUploadFile } from '../api'
import {
  ITEM_TYPE_META,
  VaultFileMeta,
  VaultItemDetail,
  VaultItemMeta,
  isSensitiveField,
  maskSecretValue,
} from '../types'

interface ItemDetailDrawerProps {
  meta: VaultItemMeta
  detail: VaultItemDetail | null
  revealing: boolean
  onReveal: () => Promise<void>
  onEdit: (detail: VaultItemDetail) => void
  onDeleted: () => Promise<void>
  onFilesChanged: () => Promise<void>
  onNotify: (msg: string) => void
}

export function ItemDetailDrawer({
  meta,
  detail,
  revealing,
  onReveal,
  onEdit,
  onDeleted,
  onFilesChanged,
  onNotify,
}: ItemDetailDrawerProps) {
  const [visibleKeys, setVisibleKeys] = useState<Record<string, boolean>>({})
  const [confirmDelete, setConfirmDelete] = useState(false)
  const [uploading, setUploading] = useState(false)
  const [dragOver, setDragOver] = useState(false)
  const [deleting, setDeleting] = useState(false)

  async function copyValue(label: string, text: string, sensitive = false) {
    await navigator.clipboard.writeText(text)
    onNotify(sensitive ? `${label} disalin ke clipboard (harap bersihkan setelah pakai).` : `${label} disalin.`)
  }

  async function handleFileUpload(file: File | undefined) {
    if (!file) return
    setUploading(true)
    try {
      await apiUploadFile<VaultFileMeta>(`/api/ui/items/${meta.id}/files`, file)
      onNotify(`File '${file.name}' berhasil dienkripsi (AES-256-GCM chunked) dan disimpan.`)
      await onFilesChanged()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal mengunggah file.')
    } finally {
      setUploading(false)
    }
  }

  async function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault()
    setDragOver(false)
    const file = e.dataTransfer.files?.[0]
    await handleFileUpload(file)
  }

  async function handleDeleteFile(fileId: string, filename: string) {
    try {
      await apiMutate('DELETE', `/api/ui/files/${fileId}`)
      onNotify(`Lampiran '${filename}' dihapus permanen.`)
      await onFilesChanged()
    } catch (err) {
      onNotify(err instanceof Error ? err.message : 'Gagal menghapus file.')
    }
  }

  async function handleDeleteItem() {
    setDeleting(true)
    try {
      await apiMutate('DELETE', `/api/ui/items/${meta.id}`)
      onNotify(`Item '${meta.title}' berhasil dihapus.`)
      setConfirmDelete(false)
      await onDeleted()
    } finally {
      setDeleting(false)
    }
  }

  return (
    <div className="w-full lg:w-[460px] shrink-0 border-l border-slate-800 bg-slate-900/60 flex flex-col overflow-hidden">
      <div className="p-5 border-b border-slate-800 space-y-2">
        <div className="flex items-start justify-between gap-2">
          <div>
            <span className="inline-block rounded bg-slate-800 px-2 py-0.5 text-[10px] font-medium text-teal-300 uppercase tracking-wide mb-1">
              {ITEM_TYPE_META[meta.item_type].label} • {meta.environment}
            </span>
            <h3 className="text-base font-semibold text-white">{meta.title}</h3>
          </div>
          <div className="flex items-center gap-1">
            {detail && (
              <button
                type="button"
                onClick={() => onEdit(detail)}
                title="Edit item"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
              >
                <Pencil className="h-4 w-4" />
              </button>
            )}
            <button
              type="button"
              onClick={() => setConfirmDelete(true)}
              title="Hapus item"
              className="rounded-lg p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-300 cursor-pointer"
            >
              <Trash2 className="h-4 w-4" />
            </button>
          </div>
        </div>

        <div className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-1.5">
          <code className="text-xs text-teal-300 truncate">{meta.handle}</code>
          <button
            type="button"
            onClick={() => void copyValue('Handle', meta.handle)}
            className="text-slate-400 hover:text-white cursor-pointer"
            title="Salin handle simbolik untuk agen AI"
          >
            <Copy className="h-3.5 w-3.5" />
          </button>
        </div>

        {confirmDelete && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3 text-xs text-rose-100 space-y-2">
            <p>Hapus permanen item ini beserta seluruh file lampirannya?</p>
            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setConfirmDelete(false)}
                className="rounded border border-slate-600 px-2.5 py-1 text-slate-200 cursor-pointer"
              >
                Batal
              </button>
              <button
                type="button"
                disabled={deleting}
                onClick={() => void handleDeleteItem()}
                className="rounded bg-rose-600 hover:bg-rose-500 px-2.5 py-1 font-medium text-white cursor-pointer"
              >
                {deleting ? 'Menghapus...' : 'Ya, Hapus Permanen'}
              </button>
            </div>
          </div>
        )}
      </div>

      <div className="flex-1 overflow-auto p-5 space-y-5">
        {!detail ? (
          <div className="rounded-xl border border-slate-800 bg-slate-950/70 p-6 text-center space-y-3">
            <LockOpen className="h-8 w-8 text-teal-400 mx-auto" />
            <p className="text-xs text-slate-400">
              Isi rahasia tetap terenkripsi hingga Anda menekan tombol buka. Setiap aksi buka dicatat pada Audit Log.
            </p>
            <button
              type="button"
              disabled={revealing}
              onClick={() => void onReveal()}
              className="inline-flex items-center gap-2 rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white cursor-pointer"
            >
              <Eye className="h-3.5 w-3.5" />
              {revealing ? 'Mendekripsi...' : 'Dekripsi & Lihat Isi'}
            </button>
          </div>
        ) : (
          <>
            <div className="space-y-3">
              <h4 className="text-xs font-medium uppercase tracking-wider text-slate-400">
                Field Terenkripsi (v{detail.key_version})
              </h4>
              {Object.entries(detail.payload).map(([key, rawVal]) => {
                const strVal = typeof rawVal === 'string' ? rawVal : JSON.stringify(rawVal, null, 2)
                const sensitive = isSensitiveField(key)
                const shown = !sensitive || Boolean(visibleKeys[key])
                return (
                  <div key={key} className="rounded-lg border border-slate-800 bg-slate-950/80 p-3 space-y-1.5">
                    <div className="flex items-center justify-between">
                      <span className="font-mono text-[11px] text-slate-400">{key}</span>
                      <div className="flex items-center gap-1.5">
                        {sensitive && (
                          <button
                            type="button"
                            onClick={() => setVisibleKeys((prev) => ({ ...prev, [key]: !prev[key] }))}
                            className="p-1 text-slate-400 hover:text-white cursor-pointer"
                            title={shown ? 'Sembunyikan' : 'Tampilkan'}
                          >
                            {shown ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                          </button>
                        )}
                        <button
                          type="button"
                          onClick={() => void copyValue(key, strVal, sensitive)}
                          className="p-1 text-slate-400 hover:text-white cursor-pointer"
                          title="Salin nilai"
                        >
                          <Copy className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                    <pre className="font-mono text-xs text-slate-100 whitespace-pre-wrap break-all">
                      {shown ? strVal || '—' : maskSecretValue(strVal)}
                    </pre>
                  </div>
                )
              })}
            </div>

            <div className="space-y-3 pt-4 border-t border-slate-800">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-medium uppercase tracking-wider text-slate-400">
                  File Lampiran Terenkripsi ({detail.files.length})
                </h4>
              </div>

              <div
                onDragOver={(e) => {
                  e.preventDefault()
                  setDragOver(true)
                }}
                onDragLeave={() => setDragOver(false)}
                onDrop={(e) => void handleDrop(e)}
                className={`rounded-xl border-2 border-dashed p-4 text-center transition ${
                  dragOver
                    ? 'border-teal-400 bg-teal-500/10'
                    : 'border-slate-700 bg-slate-950/60 hover:border-slate-600'
                }`}
              >
                <Upload className="h-5 w-5 text-slate-400 mx-auto mb-1.5" />
                <p className="text-xs text-slate-300">
                  {uploading ? 'Mengenkripsi & menyimpan blob...' : 'Tarik & lepas file di sini (maks 25 MB)'}
                </p>
                <label className="mt-2 inline-block rounded-md border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-1 text-[11px] text-slate-200 cursor-pointer">
                  Pilih File (.pem, .env, PDF, KTP, dll)
                  <input
                    type="file"
                    className="hidden"
                    disabled={uploading}
                    onChange={(e) => {
                      const f = e.target.files?.[0]
                      e.target.value = ''
                      void handleFileUpload(f)
                    }}
                  />
                </label>
              </div>

              {detail.files.length > 0 && (
                <div className="space-y-2">
                  {detail.files.map((f) => (
                    <div
                      key={f.id}
                      className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2"
                    >
                      <div className="min-w-0 flex items-center gap-2.5">
                        <FileLock2 className="h-4 w-4 text-teal-400 shrink-0" />
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-slate-200 truncate">{f.filename}</p>
                          <p className="font-mono text-[10px] text-slate-500">
                            {(f.size_bytes / 1024).toFixed(1)} KB • sha256:{f.sha256_plaintext.slice(0, 12)}…
                          </p>
                        </div>
                      </div>
                      <div className="flex items-center gap-1 shrink-0">
                        <a
                          href={`/api/ui/files/${f.id}/download`}
                          className="rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-teal-300"
                          title="Dekripsi & Unduh"
                        >
                          <Download className="h-3.5 w-3.5" />
                        </a>
                        <button
                          type="button"
                          onClick={() => void handleDeleteFile(f.id, f.filename)}
                          className="rounded p-1.5 text-slate-400 hover:bg-rose-500/15 hover:text-rose-300 cursor-pointer"
                          title="Hapus file"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  )
}
