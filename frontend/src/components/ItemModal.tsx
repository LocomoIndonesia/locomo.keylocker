import { DragEvent, FormEvent, useState } from 'react'
import { FileCode2, FileLock2, Plus, Trash2, Upload, X } from 'lucide-react'
import { apiMutate, apiUploadFile } from '../api'
import { EnvironmentType, ITEM_TYPE_META, ItemType, VaultItemDetail, VaultSection } from '../types'

interface ItemModalProps {
  sections: VaultSection[]
  defaultSectionId: string
  editingItem?: VaultItemDetail | null
  mode: 'create' | 'edit' | 'import_env'
  onClose: () => void
  onSaved: () => Promise<void>
}

export function ItemModal({
  sections,
  defaultSectionId,
  editingItem,
  mode,
  onClose,
  onSaved,
}: ItemModalProps) {
  const initialType: ItemType = editingItem?.item_type ?? (mode === 'import_env' ? 'env_bundle' : 'credential')
  const [sectionId, setSectionId] = useState(editingItem?.section_id ?? defaultSectionId ?? sections[0]?.id ?? '')
  const [itemType, setItemType] = useState<ItemType>(initialType)
  const [title, setTitle] = useState(editingItem?.title ?? '')
  const [handle, setHandle] = useState(editingItem?.handle ?? 'lkl://project/env/name')
  const [serviceName, setServiceName] = useState(editingItem?.service_name ?? '')
  const [environment, setEnvironment] = useState<EnvironmentType>(editingItem?.environment ?? 'prod')
  const [tagsText, setTagsText] = useState((editingItem?.tags ?? []).join(', '))

  // Standard & custom fields for create/edit
  const initialFields = () => {
    if (editingItem) {
      return Object.entries(editingItem.payload).map(([k, v]) => ({
        key: k,
        value: typeof v === 'string' ? v : JSON.stringify(v, null, 2),
      }))
    }
    return ITEM_TYPE_META[initialType].defaultFields.map((f) => ({ key: f.key, value: '' }))
  }
  const [fields, setFields] = useState<{ key: string; value: string }[]>(initialFields)

  // Env importer state
  const [envFilename, setEnvFilename] = useState('.env')
  const [rawEnvText, setRawEnvText] = useState('')

  // Inline encrypted file picker (1-step create + upload)
  const [pendingFiles, setPendingFiles] = useState<File[]>([])
  const [dragOver, setDragOver] = useState(false)

  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  function addPendingFiles(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return
    setPendingFiles((prev) => [...prev, ...Array.from(fileList)])
  }

  function handleDrop(e: DragEvent<HTMLDivElement>) {
    e.preventDefault()
    setDragOver(false)
    addPendingFiles(e.dataTransfer.files)
  }

  function handleTypeChange(nextType: ItemType) {
    setItemType(nextType)
    if (!editingItem) {
      setFields(ITEM_TYPE_META[nextType].defaultFields.map((f) => ({ key: f.key, value: '' })))
    }
  }

  async function handleSubmit(e: FormEvent) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      if (mode === 'import_env') {
        await apiMutate('POST', '/api/ui/items/import-env', {
          section_id: sectionId,
          handle: handle.trim(),
          title: title.trim(),
          service_name: serviceName.trim() || null,
          environment,
          filename: envFilename.trim() || '.env',
          raw_env_text: rawEnvText,
        })
      } else {
        const payloadObj: Record<string, string> = {}
        for (const f of fields) {
          const k = f.key.trim()
          if (k) payloadObj[k] = f.value
        }
        const tags = tagsText
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean)

        if (mode === 'edit' && editingItem) {
          await apiMutate('PUT', `/api/ui/items/${editingItem.id}`, {
            section_id: sectionId,
            title: title.trim(),
            service_name: serviceName.trim() || null,
            environment,
            tags,
            payload: payloadObj,
          })
        } else {
          const created = await apiMutate<{ id: string }>('POST', '/api/ui/items', {
            section_id: sectionId,
            item_type: itemType,
            handle: handle.trim(),
            title: title.trim(),
            service_name: serviceName.trim() || null,
            environment,
            tags,
            payload: payloadObj,
          })
          // Upload any selected files immediately in 1 step
          for (const f of pendingFiles) {
            await apiUploadFile(`/api/ui/items/${created.id}/files`, f)
          }
        }
      }
      await onSaved()
      onClose()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Gagal menyimpan item.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div className="w-full max-w-2xl max-h-[90vh] flex flex-col rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl">
        <div className="flex items-center justify-between px-6 py-4 border-b border-slate-800">
          <div className="flex items-center gap-2">
            {mode === 'import_env' && <FileCode2 className="h-4 w-4 text-teal-400" />}
            <h3 className="text-base font-semibold text-white">
              {mode === 'import_env'
                ? 'Import File .env Terenkripsi'
                : mode === 'edit'
                  ? 'Edit Item Vault'
                  : 'Tambah Rahasia Baru'}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white cursor-pointer"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="flex-1 overflow-auto p-6 space-y-4">
          {error && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
              {error}
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-300 mb-1">Section / Kategori</label>
              <select
                required
                value={sectionId}
                onChange={(e) => setSectionId(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
              >
                {sections.map((s) => (
                  <option key={s.id} value={s.id}>
                    {s.name}
                  </option>
                ))}
              </select>
            </div>

            {mode !== 'import_env' && (
              <div>
                <label className="block text-xs text-slate-300 mb-1">Tipe Item</label>
                <select
                  disabled={mode === 'edit'}
                  value={itemType}
                  onChange={(e) => handleTypeChange(e.target.value as ItemType)}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white disabled:opacity-60 focus:border-teal-500 focus:outline-none"
                >
                  {(Object.keys(ITEM_TYPE_META) as ItemType[]).map((t) => (
                    <option key={t} value={t}>
                      {ITEM_TYPE_META[t].label}
                    </option>
                  ))}
                </select>
              </div>
            )}

            <div>
              <label className="block text-xs text-slate-300 mb-1">Judul</label>
              <input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="mis. VPS Ubuntu Produksi"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Handle Simbolik (untuk Agen AI)</label>
              <input
                required
                disabled={mode === 'edit'}
                value={handle}
                onChange={(e) => setHandle(e.target.value)}
                placeholder="lkl://locomo.id/prod/ssh"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-teal-300 disabled:opacity-60 focus:border-teal-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Layanan / Service (opsional)</label>
              <input
                value={serviceName}
                onChange={(e) => setServiceName(e.target.value)}
                placeholder="mis. cpanel, ubuntu-vps, github, gemini"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
              />
            </div>

            <div>
              <label className="block text-xs text-slate-300 mb-1">Environment</label>
              <select
                value={environment}
                onChange={(e) => setEnvironment(e.target.value as EnvironmentType)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
              >
                <option value="prod">prod</option>
                <option value="staging">staging</option>
                <option value="dev">dev</option>
                <option value="personal">personal</option>
              </select>
            </div>
          </div>

          {mode !== 'import_env' && (
            <div>
              <label className="block text-xs text-slate-300 mb-1">Tags (pisah koma, non-sensitif)</label>
              <input
                value={tagsText}
                onChange={(e) => setTagsText(e.target.value)}
                placeholder="deploy, hosting, cpanel"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-teal-500 focus:outline-none"
              />
            </div>
          )}

          {mode === 'import_env' ? (
            <div className="space-y-3 pt-2 border-t border-slate-800">
              <div>
                <label className="block text-xs text-slate-300 mb-1">Nama File Target</label>
                <input
                  value={envFilename}
                  onChange={(e) => setEnvFilename(e.target.value)}
                  className="w-48 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-white"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-300 mb-1">Tempel Isi File .env (akan dienkripsi AES-256-GCM)</label>
                <textarea
                  required
                  rows={8}
                  value={rawEnvText}
                  onChange={(e) => setRawEnvText(e.target.value)}
                  placeholder={"APP_KEY=base64:...\nDB_PASSWORD=...\nGEMINI_API_KEY=..."}
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 focus:border-teal-500 focus:outline-none"
                />
              </div>
            </div>
          ) : (
            <div className="space-y-3 pt-2 border-t border-slate-800">
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium text-slate-300">Data Terenkripsi (Ciphertext Payload)</span>
                <button
                  type="button"
                  onClick={() => setFields([...fields, { key: '', value: '' }])}
                  className="inline-flex items-center gap-1 rounded-md border border-slate-700 bg-slate-800 hover:bg-slate-700 px-2.5 py-1 text-[11px] text-slate-200 cursor-pointer"
                >
                  <Plus className="h-3 w-3" /> Tambah Field Custom
                </button>
              </div>
              {fields.map((field, idx) => {
                const tmpl = ITEM_TYPE_META[itemType].defaultFields.find((d) => d.key === field.key)
                const isMulti = tmpl?.multiline || field.value.includes('\n') || field.key === 'private_key' || field.key === 'raw'
                return (
                  <div key={idx} className="rounded-lg border border-slate-800 bg-slate-950/70 p-3 space-y-2">
                    <div className="flex items-center gap-2">
                      <input
                        value={field.key}
                        onChange={(e) => {
                          const next = [...fields]
                          next[idx] = { ...field, key: e.target.value }
                          setFields(next)
                        }}
                        placeholder="nama_field"
                        className="w-44 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-xs text-teal-300 focus:border-teal-500 focus:outline-none"
                      />
                      <span className="text-[11px] text-slate-500 flex-1">{tmpl?.label || 'Custom Field'}</span>
                      <button
                        type="button"
                        onClick={() => setFields(fields.filter((_, i) => i !== idx))}
                        className="p-1 text-slate-500 hover:text-rose-400 cursor-pointer"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                    {isMulti ? (
                      <textarea
                        rows={4}
                        value={field.value}
                        onChange={(e) => {
                          const next = [...fields]
                          next[idx] = { ...field, value: e.target.value }
                          setFields(next)
                        }}
                        className="w-full rounded border border-slate-700 bg-slate-900 p-2 font-mono text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
                      />
                    ) : (
                      <input
                        type={tmpl?.secret ? 'password' : 'text'}
                        value={field.value}
                        onChange={(e) => {
                          const next = [...fields]
                          next[idx] = { ...field, value: e.target.value }
                          setFields(next)
                        }}
                        className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-teal-500 focus:outline-none"
                      />
                    )}
                  </div>
                )
              })}

              {mode === 'create' && (
                <div className="space-y-2.5 pt-3 border-t border-slate-800">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-medium text-slate-300">
                      {itemType === 'secure_file'
                        ? 'Upload File untuk Dienkripsi (AES-256-GCM Chunked)'
                        : 'Lampiran File Terenkripsi (Opsional)'}
                    </span>
                    <span className="text-[11px] text-slate-500">Maks 25 MB / file</span>
                  </div>
                  <div
                    onDragOver={(e) => {
                      e.preventDefault()
                      setDragOver(true)
                    }}
                    onDragLeave={() => setDragOver(false)}
                    onDrop={handleDrop}
                    className={`rounded-xl border-2 border-dashed p-4 text-center transition ${
                      dragOver
                        ? 'border-teal-400 bg-teal-500/10'
                        : itemType === 'secure_file'
                          ? 'border-teal-500/50 bg-teal-500/5 hover:border-teal-400'
                          : 'border-slate-700 bg-slate-950/60 hover:border-slate-600'
                    }`}
                  >
                    <Upload className="h-5 w-5 text-teal-400 mx-auto mb-1.5" />
                    <p className="text-xs text-slate-300">
                      Tarik &amp; lepas file di sini (.pdf, .txt, .pem, .env, foto KTP, dll)
                    </p>
                    <label className="mt-2 inline-block rounded-md border border-slate-700 bg-slate-800 hover:bg-slate-700 px-3 py-1.5 text-[11px] text-slate-200 cursor-pointer">
                      Pilih File dari Komputer
                      <input
                        type="file"
                        multiple
                        className="hidden"
                        onChange={(e) => {
                          addPendingFiles(e.target.files)
                          e.target.value = ''
                        }}
                      />
                    </label>
                  </div>
                  {pendingFiles.length > 0 && (
                    <div className="space-y-1.5">
                      {pendingFiles.map((f, idx) => (
                        <div
                          key={`${f.name}-${idx}`}
                          className="flex items-center justify-between gap-2 rounded-lg border border-slate-800 bg-slate-950 px-3 py-2"
                        >
                          <div className="flex items-center gap-2 min-w-0">
                            <FileLock2 className="h-3.5 w-3.5 text-teal-400 shrink-0" />
                            <span className="text-xs text-slate-200 truncate">{f.name}</span>
                            <span className="font-mono text-[10px] text-slate-500 shrink-0">
                              {(f.size / 1024).toFixed(1)} KB
                            </span>
                          </div>
                          <button
                            type="button"
                            onClick={() => setPendingFiles((prev) => prev.filter((_, i) => i !== idx))}
                            className="p-1 text-slate-500 hover:text-rose-400 cursor-pointer"
                            title="Hapus dari antrean upload"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-slate-700 px-4 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Batal
            </button>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg bg-teal-600 hover:bg-teal-500 disabled:opacity-50 px-4 py-2 text-xs font-medium text-white cursor-pointer"
            >
              {busy ? 'Mengenkripsi...' : 'Simpan Terenkripsi'}
            </button>
          </div>
        </form>
      </div>
    </div>
  )
}
