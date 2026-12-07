import { getScanById } from "../../../lib/scans"

function isAuthed(req) {
  return (req.headers.cookie || "").includes("token=")
}

// Strip terminal colour codes so tool evidence reads cleanly in JSON.
const ANSI = /\u001b\[[0-9;?]*[ -/]*[@-~]/g

function clean(value) {
  if (typeof value === "string") return value.replace(ANSI, "")
  if (Array.isArray(value)) return value.map(clean)
  if (value && typeof value === "object") {
    const out = {}
    for (const [key, val] of Object.entries(value)) out[key] = clean(val)
    return out
  }
  return value
}

// Drop empty values so the payload stays short and readable.
function compact(value) {
  if (Array.isArray(value)) {
    return value.map(compact).filter((item) => item !== undefined)
  }
  if (value && typeof value === "object") {
    const out = {}
    for (const [key, val] of Object.entries(value)) {
      const next = compact(val)
      if (next === undefined) continue
      if (Array.isArray(next) && next.length === 0) continue
      if (next && typeof next === "object" && !Array.isArray(next) && Object.keys(next).length === 0) continue
      out[key] = next
    }
    return out
  }
  if (value === null || value === undefined || value === "") return undefined
  return value
}

// Human-sized view of a scan: metadata, summary and findings, but not the
// multi-megabyte raw `checks` / `allFindings` dumps.
function simplifyScan(scan) {
  return compact(
    clean({
      id: scan.id,
      tool: scan.tool,
      target: scan.target,
      startedAt: scan.startedAt,
      finishedAt: scan.finishedAt,
      durationMs: scan.durationMs,
      createdAt: scan.createdAt,
      summary: scan.summary,
      findings: scan.findings,
      manual: scan.manual,
      tls: scan.tls,
      secretConfig: scan.secretConfig,
      reportPath: scan.reportPath,
    })
  )
}

function simplifyFinding(scan, finding) {
  return compact(
    clean({
      scan: {
        id: scan.id,
        tool: scan.tool,
        target: scan.target,
        createdAt: scan.createdAt,
      },
      finding,
    })
  )
}

function safeName(value) {
  return String(value || "finding").replace(/[^a-zA-Z0-9._-]+/g, "-")
}

export default function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET")
    return res.status(405).json({ ok: false, message: "Method not allowed" })
  }

  if (!isAuthed(req)) {
    return res.status(401).json({ ok: false, message: "Login required" })
  }

  const scan = getScanById(req.query.id)
  if (!scan) {
    return res.status(404).json({ ok: false, message: "Scan not found" })
  }

  const download = String(req.query.download || "") === "1"
  const raw = String(req.query.raw || "") === "1"
  const findingParam = req.query.finding

  let payload = raw ? scan : simplifyScan(scan)
  let filename = `scan-${scan.id}.json`

  if (findingParam !== undefined && findingParam !== "") {
    const findings = Array.isArray(scan.findings) ? scan.findings : []
    const asNumber = Number(findingParam)
    let index = -1
    let finding = null

    if (Number.isInteger(asNumber) && asNumber >= 0) {
      index = asNumber
      finding = findings[asNumber] || null
    } else {
      index = findings.findIndex((item) => String(item.id) === String(findingParam))
      finding = index >= 0 ? findings[index] : null
    }

    if (!finding) {
      return res.status(404).json({ ok: false, message: "Finding not found in this scan" })
    }

    payload = raw
      ? {
          scan: {
            id: scan.id,
            tool: scan.tool,
            target: scan.target,
            createdAt: scan.createdAt,
          },
          finding,
        }
      : simplifyFinding(scan, finding)
    filename = `scan-${scan.id}-${safeName(finding.id || index)}.json`
  }

  if (download) {
    res.setHeader("Content-Type", "application/json; charset=utf-8")
    res.setHeader("Content-Disposition", `attachment; filename="${filename}"`)
    return res.status(200).send(JSON.stringify(payload, null, 2))
  }

  return res.status(200).json(payload)
}
