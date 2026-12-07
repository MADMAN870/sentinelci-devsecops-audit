import React, { useState, useEffect, useCallback } from "react"
import Link from "next/link"
import { getTool } from "../../lib/tools"
import ScanJsonModal from "../../components/ScanJsonModal"

const STATUS_STYLES = {
  VULNERABLE: "bg-red-500/10 text-red-400 border-red-500/20",
  PARTIAL: "bg-amber-500/10 text-amber-400 border-amber-500/20",
  "NEEDS REVIEW": "bg-amber-500/10 text-amber-400 border-amber-500/20",
  PASSED: "bg-emerald-500/10 text-emerald-400 border-emerald-500/20",
  UNKNOWN: "bg-white/[0.06] text-gray-400 border-white/[0.08]",
}

const SEV_STYLES = {
  Critical: "bg-red-500/10 text-red-400",
  High: "bg-orange-500/10 text-orange-400",
  Medium: "bg-amber-500/10 text-amber-400",
  Unknown: "bg-white/[0.06] text-gray-400",
}

function formatWhen(value) {
  if (!value) return ""
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return ""
  return date.toLocaleString()
}

export default function GitLabAudit() {
  const [scanning, setScanning] = useState(false)
  const [scan, setScan] = useState(null)
  const [latest, setLatest] = useState(null)
  const [totals, setTotals] = useState(null)
  const [error, setError] = useState("")
  const [jsonModalOpen, setJsonModalOpen] = useState(false)
  const [jsonLoading, setJsonLoading] = useState(false)
  const [jsonText, setJsonText] = useState("")
  const [jsonError, setJsonError] = useState("")
  const [jsonTitle, setJsonTitle] = useState("")
  const [jsonDownloadUrl, setJsonDownloadUrl] = useState("")
  const tool = getTool("gitlab-audit")

  const loadStored = useCallback(async () => {
    try {
      const res = await fetch("/api/scans/latest?tool=gitlab-audit")
      if (!res.ok) return
      const payload = await res.json()
      if (!payload || !payload.ok) return
      setLatest(payload.scan || null)
      setTotals(payload.totals || null)
    } catch (_) {
      /* keep the previous values */
    }
  }, [])

  useEffect(() => {
    const token = localStorage.getItem("token")
    if (!token) {
      window.location.href = "/"
      return
    }
    loadStored()
  }, [loadStored])

  async function runAudit() {
    setScanning(true)
    setError("")
    setScan(null)
    closeJson()
    setJsonText("")
    setJsonError("")
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(), 20 * 60 * 1000)
    try {
      const response = await fetch("/api/scan/gitlab", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tool: "gitlab-audit" }),
        signal: controller.signal,
      })
      const raw = await response.text()
      let payload = {}
      try {
        payload = raw ? JSON.parse(raw) : {}
      } catch (_) {}
      if (!response.ok || !payload.ok) {
        throw new Error(payload.message || `Scan failed (${response.status})`)
      }
      setScan(payload)
      // The audit was saved server-side; refresh the stored copy and all-time totals.
      loadStored()
    } catch (err) {
      if (err.name === "AbortError") {
        setError("The audit is still running on the host bridge (over 20 minutes). Check .gitlab-scan-bridge.log and reload; no partial result was saved.")
      } else if (/network|failed to fetch/i.test(err.message || "")) {
        setError("Lost the connection to the dashboard API while the audit was running. Check .gitlab-scan-bridge.log, then run the audit again.")
      } else {
        setError(err.message || "Scan failed")
      }
    } finally {
      clearTimeout(timer)
      setScanning(false)
    }
  }

  async function openJsonModal({ title, url, downloadUrl }) {
    if (!url) return
    setJsonTitle(title || "Scan JSON")
    setJsonDownloadUrl(downloadUrl || "")
    setJsonError("")
    setJsonText("")
    setJsonModalOpen(true)
    setJsonLoading(true)
    try {
      const res = await fetch(url)
      const raw = await res.text()
      if (!res.ok) throw new Error(`Could not load JSON (${res.status})`)
      setJsonText(JSON.stringify(JSON.parse(raw), null, 2))
    } catch (err) {
      setJsonError(err.message || "Could not load JSON")
    } finally {
      setJsonLoading(false)
    }
  }

  function openScanJson() {
    const id = activeScan && (activeScan.id || activeScan.scanId)
    if (!id) return
    openJsonModal({
      title: `GitLab audit · scan #${id}`,
      url: `/api/scans/${id}`,
      downloadUrl: `/api/scans/${id}?download=1`,
    })
  }

  function openFindingJson(finding, index) {
    const id = activeScan && (activeScan.id || activeScan.scanId)
    if (!id) return
    openJsonModal({
      title: `${finding.id || `Finding ${index + 1}`} · scan #${id}`,
      url: `/api/scans/${id}?finding=${index}`,
      downloadUrl: `/api/scans/${id}?finding=${index}&download=1`,
    })
  }

  function closeJson() {
    setJsonModalOpen(false)
  }

  const activeScan = scan || latest
  const scanId = activeScan && (activeScan.id || activeScan.scanId)
  const when = activeScan && formatWhen(activeScan.createdAt || activeScan.finishedAt)
  const summary = (activeScan && activeScan.summary) || {}
  const findings = (activeScan && activeScan.findings) || []
  const scanCount = totals ? totals.scans : 0

  return (
    <div className="min-h-screen bg-[#050606] p-3 md:p-5 font-sans text-[#e7e9ec] relative overflow-hidden">
      <div className="absolute top-0 left-1/3 w-[600px] h-[300px] bg-red-600/[0.06] rounded-full blur-[130px] pointer-events-none" />

      <div className="relative max-w-[1100px] mx-auto flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <Link
            href="/dashboard"
            className="flex items-center gap-2 text-[12px] text-gray-400 hover:text-gray-200 transition-colors"
          >
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" className="w-3.5 h-3.5"><path strokeLinecap="round" strokeLinejoin="round" d="M15 19l-7-7 7-7"/></svg>
            Dashboard
          </Link>
          <button
            onClick={runAudit}
            disabled={scanning}
            className="bg-emerald-600 text-white text-[12px] font-semibold rounded-lg px-3 py-1.5 hover:bg-emerald-500 transition-colors shadow-[0_0_18px_rgba(16,185,129,0.3)] disabled:opacity-50 disabled:cursor-not-allowed"
          >
            {scanning ? "Scanning GitLab..." : "Run GitLab Audit"}
          </button>
        </div>

        <div className="bg-[#0A0B0A] border border-white/[0.06] rounded-2xl p-5">
          <div className="flex items-center gap-3 flex-wrap">
            <div className="w-11 h-11 rounded-xl bg-[#101312] border border-red-500/20 flex items-center justify-center shadow-[0_0_25px_rgba(239,68,68,0.15)]">
              <svg viewBox="0 0 24 24" className="w-5 h-5" fill="none" stroke="#f87171" strokeWidth="1.7"><path strokeLinecap="round" d="M4 6h16M4 12h10M4 18h13"/><path strokeLinecap="round" strokeLinejoin="round" d="m17 15 3 3-3 3"/></svg>
            </div>
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <h1 className="text-[16px] font-semibold text-white">{tool.name}</h1>
                <span className="text-[10px] px-2 py-0.5 rounded-full bg-[#131615] border border-white/[0.08] text-gray-400">
                  G-1 · G-5 · G-9
                </span>
              </div>
              <p className="text-[12px] text-gray-500 mt-1">{tool.description}</p>
            </div>
            <span className="text-[11px] px-2.5 py-1 rounded-lg bg-[#131615] border border-white/[0.08] text-emerald-400 font-medium">
              allowlisted commands
            </span>
          </div>
        </div>

        {error && (
          <div className="bg-red-500/10 border border-red-500/20 rounded-xl p-4 text-[12px] text-red-400">
            {error}
          </div>
        )}

        {activeScan ? (
          <>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
              {[
                {
                  label: "Vulnerable (all scans)",
                  value: totals ? totals.vulnerable : summary.vulnerable ?? 0,
                  color: "#ef4444",
                },
                {
                  label: "Partial / review (all scans)",
                  value: totals ? totals.partial : summary.partial ?? 0,
                  color: "#f59e0b",
                },
                {
                  label: "Failed / skipped (all scans)",
                  value: totals
                    ? `${totals.checksFailed} / ${totals.checksSkipped}`
                    : `${summary.checksFailed ?? 0} / ${summary.checksSkipped ?? 0}`,
                  color: "#f97316",
                },
                {
                  label: "Last duration",
                  value: activeScan.durationMs ? `${(activeScan.durationMs / 1000).toFixed(1)}s` : "—",
                  color: "#10b981",
                },
              ].map((s) => (
                <div key={s.label} className="bg-[#0A0B0A] border border-white/[0.06] rounded-xl p-3">
                  <div className="flex items-center justify-between">
                    <p className="text-[11.5px] text-gray-500">{s.label}</p>
                    <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: s.color }} />
                  </div>
                  <p className="mt-1.5 text-[18px] font-semibold text-white">{s.value}</p>
                </div>
              ))}
            </div>

            <div className="bg-[#0A0B0A] border border-white/[0.06] rounded-2xl p-4">
              <div className="flex items-center justify-between flex-wrap gap-2">
                <div>
                  <p className="text-[12.5px] font-semibold text-white">
                    {scan ? "Live GitLab findings" : "Latest stored GitLab findings"}
                  </p>
                  <p className="mt-1 text-[10.5px] text-gray-600 font-mono break-all">
                    {scanId ? `scan #${scanId}` : "unsaved"} · {when}
                    {scanCount ? ` · ${scanCount} stored scan${scanCount === 1 ? "" : "s"}` : ""}
                    {activeScan.target ? ` · ${activeScan.target}` : ""}
                  </p>
                </div>
                <div className="flex items-center gap-1.5">
                  <button
                    onClick={openScanJson}
                    disabled={!scanId}
                    title="View scan JSON"
                    aria-label="View scan JSON"
                    className="w-7 h-7 flex items-center justify-center rounded-md bg-[#131615] border border-white/[0.08] text-emerald-400 hover:border-emerald-500/30 hover:text-emerald-300 disabled:opacity-40 disabled:cursor-not-allowed transition-colors"
                  >
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="w-3.5 h-3.5">
                      <path strokeLinecap="round" strokeLinejoin="round" d="M2.5 12S6 6 12 6s9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z" />
                      <circle cx="12" cy="12" r="2.5" />
                    </svg>
                  </button>
                  {scanId ? (
                    <a
                      href={`/api/scans/${scanId}?download=1`}
                      title="Download scan JSON"
                      aria-label="Download scan JSON"
                      className="w-7 h-7 flex items-center justify-center rounded-md bg-[#131615] border border-white/[0.08] text-gray-300 hover:border-white/[0.16] hover:text-white transition-colors"
                    >
                      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="w-3.5 h-3.5">
                        <path strokeLinecap="round" strokeLinejoin="round" d="M12 3v12m0 0 4-4m-4 4-4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
                      </svg>
                    </a>
                  ) : null}
                </div>
              </div>

              <div className="mt-3 overflow-x-auto">
                <table className="w-full text-[11.5px]">
                  <thead>
                    <tr className="bg-[#131615] text-gray-500">
                      <th className="font-medium text-left px-3 py-2">ID</th>
                      <th className="font-medium text-left px-3 py-2">Vulnerability</th>
                      <th className="font-medium text-left px-3 py-2">Tools</th>
                      <th className="font-medium text-left px-3 py-2">Status</th>
                      <th className="font-medium text-left px-3 py-2">Severity</th>
                      <th className="font-medium text-right px-3 py-2">JSON</th>
                    </tr>
                  </thead>
                  <tbody>
                    {findings.map((f, i) => (
                      <tr key={f.id} className="border-t border-white/[0.05] align-top">
                        <td className="px-3 py-2.5 text-gray-500 font-mono">{f.id}</td>
                        <td className="px-3 py-2.5">
                          <p className="text-gray-200">{f.vuln}</p>
                          <p className="mt-1 text-[10.5px] text-gray-500">{f.detail}</p>
                        </td>
                        <td className="px-3 py-2.5 text-gray-500">{f.tool}</td>
                        <td className="px-3 py-2.5">
                          <span className={`px-2 py-0.5 rounded-md border text-[10.5px] font-medium ${STATUS_STYLES[f.status] || STATUS_STYLES.UNKNOWN}`}>
                            {f.status}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <span className={`px-2 py-0.5 rounded-md text-[10.5px] font-medium ${SEV_STYLES[f.severity] || SEV_STYLES.Unknown}`}>
                            {f.severity}
                          </span>
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              onClick={() => openFindingJson(f, i)}
                              title="View finding JSON"
                              aria-label="View finding JSON"
                              className="w-6 h-6 flex items-center justify-center rounded-md bg-[#131615] border border-white/[0.08] text-emerald-400 hover:border-emerald-500/30 hover:text-emerald-300 transition-colors"
                            >
                              <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="w-3 h-3">
                                <path strokeLinecap="round" strokeLinejoin="round" d="M2.5 12S6 6 12 6s9.5 6 9.5 6-3.5 6-9.5 6-9.5-6-9.5-6z" />
                                <circle cx="12" cy="12" r="2.5" />
                              </svg>
                            </button>
                            {scanId ? (
                              <a
                                href={`/api/scans/${scanId}?finding=${i}&download=1`}
                                title="Download finding JSON"
                                aria-label="Download finding JSON"
                                className="w-6 h-6 flex items-center justify-center rounded-md bg-[#131615] border border-white/[0.08] text-gray-300 hover:border-white/[0.16] hover:text-white transition-colors"
                              >
                                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" className="w-3 h-3">
                                  <path strokeLinecap="round" strokeLinejoin="round" d="M12 3v12m0 0 4-4m-4 4-4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
                                </svg>
                              </a>
                            ) : null}
                          </div>
                        </td>
                      </tr>
                    ))}
                    {findings.length === 0 && (
                      <tr className="border-t border-white/[0.05]">
                        <td colSpan={6} className="px-3 py-6 text-center text-gray-600">
                          This stored scan produced no surfaced findings.
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>

            </div>

            {activeScan.manual && activeScan.manual.length > 0 && (
              <div className="bg-[#0A0B0A] border border-white/[0.06] rounded-2xl p-4">
                <p className="text-[12.5px] font-semibold text-white">Still requires manual verification</p>
                <ul className="mt-2 list-disc list-inside space-y-1 text-[11.5px] text-gray-500">
                  {activeScan.manual.map((item) => (
                    <li key={item}>{item}</li>
                  ))}
                </ul>
              </div>
            )}

            {scan && scan.checks ? (
              <div className="bg-[#0A0B0A] border border-white/[0.06] rounded-2xl p-4">
                <p className="text-[12.5px] font-semibold text-white">Raw tool output</p>
                <pre className="mt-3 max-h-96 overflow-auto rounded-lg bg-[#050606] border border-white/[0.05] p-3 text-[10.5px] leading-relaxed text-gray-400 whitespace-pre-wrap">
{scan.checks.map((c) => `$ ${c.command}\n${c.output || "(no output)"}`).join("\n\n")}
                </pre>
              </div>
            ) : null}
          </>
        ) : (
          <div className="bg-[#0A0B0A] border border-white/[0.06] rounded-2xl p-4">
            <p className="text-[12px] text-gray-400">No GitLab audit has been stored yet.</p>
            <p className="mt-1 text-[10.5px] text-gray-600">
              Run the audit; the result is saved to the dashboard database and its latest findings appear here.
            </p>
          </div>
        )}
      </div>

      <ScanJsonModal
        open={jsonModalOpen}
        title={jsonTitle}
        downloadUrl={jsonDownloadUrl}
        jsonText={jsonText}
        loading={jsonLoading}
        error={jsonError}
        onClose={closeJson}
      />
    </div>
  )
}
