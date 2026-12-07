import React, { useEffect } from "react"

// Full-screen JSON viewer for a stored scan or a single finding. The download
// action lives inside the modal so the page only needs icon buttons.
export default function ScanJsonModal({ open, title, downloadUrl, jsonText, loading, error, onClose }) {
  useEffect(() => {
    if (!open) return
    function onKey(event) {
      if (event.key === "Escape") onClose()
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [open, onClose])

  if (!open) return null

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-3 md:p-6" role="dialog" aria-modal="true" aria-label="JSON viewer">
      <div className="absolute inset-0 bg-black/70 backdrop-blur-sm" onClick={onClose} />

      <div className="relative w-full max-w-4xl max-h-[88vh] flex flex-col bg-[#0A0B0A] border border-white/[0.1] rounded-2xl shadow-[0_0_90px_rgba(0,0,0,0.7)] overflow-hidden">
        <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-white/[0.06]">
          <div className="min-w-0">
            <p className="text-[12.5px] font-semibold text-white truncate">{title || "Scan JSON"}</p>
            <p className="text-[10.5px] text-gray-600">Simplified, read-only JSON</p>
          </div>

          <div className="flex items-center gap-2">
            {downloadUrl ? (
              <a
                href={downloadUrl}
                title="Download JSON"
                aria-label="Download JSON"
                className="flex items-center gap-1.5 text-[10.5px] font-medium px-2.5 py-1.5 rounded-md bg-[#131615] border border-white/[0.08] text-gray-300 hover:border-white/[0.16] hover:text-white transition-colors"
              >
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="w-3.5 h-3.5">
                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 3v12m0 0 4-4m-4 4-4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
                </svg>
                Download
              </a>
            ) : null}

            <button
              onClick={onClose}
              title="Close"
              aria-label="Close JSON viewer"
              className="w-7 h-7 flex items-center justify-center rounded-md bg-[#131615] border border-white/[0.08] text-gray-400 hover:text-white hover:border-white/[0.16] transition-colors"
            >
              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="w-3.5 h-3.5">
                <path strokeLinecap="round" strokeLinejoin="round" d="M6 6l12 12M18 6L6 18" />
              </svg>
            </button>
          </div>
        </div>

        <div className="flex-1 min-h-0 overflow-auto p-4">
          {loading ? (
            <p className="text-[11.5px] text-gray-500">Loading JSON…</p>
          ) : error ? (
            <p className="text-[11.5px] text-red-400">{error}</p>
          ) : (
            <pre className="text-[11px] leading-relaxed text-gray-300 whitespace-pre-wrap font-mono">
{jsonText}
            </pre>
          )}
        </div>
      </div>
    </div>
  )
}
