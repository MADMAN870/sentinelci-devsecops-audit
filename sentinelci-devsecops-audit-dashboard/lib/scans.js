// Persistent scan history. The full runner result is kept in the `result`
// column; the summary/findings columns are denormalised so list screens can
// read a scan without parsing the (sometimes multi-megabyte) raw output.
import db from "./db"

function parseJson(value, fallback) {
  if (value === null || value === undefined) return fallback
  try {
    return JSON.parse(value)
  } catch {
    return fallback
  }
}

export function saveScan(result) {
  const info = db
    .prepare(
      `INSERT INTO scans (tool, target, summary, findings, result, created_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .run(
      String(result.tool || "all"),
      result.target || null,
      JSON.stringify(result.summary || {}),
      JSON.stringify(result.findings || []),
      JSON.stringify(result),
      new Date().toISOString()
    )
  return Number(info.lastInsertRowid)
}

// A full audit can be requested as either "all" or "gitlab-audit"; both name
// the same scan, so lookups must consider the two aliases.
function toolVariants(tool) {
  const value = String(tool || "").toLowerCase()
  return value === "gitlab-audit" ? ["gitlab-audit", "all"] : [value]
}

export function getLatestScan(tool) {
  const variants = toolVariants(tool)
  const placeholders = variants.map(() => "?").join(",")
  const row = db
    .prepare(
      `SELECT id, created_at, result FROM scans
       WHERE tool IN (${placeholders})
       ORDER BY id DESC
       LIMIT 1`
    )
    .get(...variants)

  if (!row) return null
  const result = parseJson(row.result, {})
  // Report the tool the caller asked for, not the raw request alias.
  const displayTool = String(tool || result.tool || "all")
  return {
    ...result,
    tool: result.tool === "all" ? displayTool : result.tool,
    id: Number(row.id),
    createdAt: row.created_at,
  }
}

// All-time totals for a tool: each stored scan adds its counts, so the page
// can show an accumulating "vulnerable" number instead of only the last run.
export function getScanTotals(tool) {
  const variants = toolVariants(tool)
  const placeholders = variants.map(() => "?").join(",")
  const rows = db
    .prepare(`SELECT summary FROM scans WHERE tool IN (${placeholders})`)
    .all(...variants)
  const totals = {
    scans: rows.length,
    total: 0,
    vulnerable: 0,
    partial: 0,
    passed: 0,
    unknown: 0,
    checksFailed: 0,
    checksSkipped: 0,
  }

  for (const row of rows) {
    const summary = parseJson(row.summary, {}) || {}
    for (const key of ["total", "vulnerable", "partial", "passed", "unknown", "checksFailed", "checksSkipped"]) {
      totals[key] += Number(summary[key]) || 0
    }
  }

  return totals
}

export function getScanById(id) {
  const row = db
    .prepare(`SELECT id, created_at, result FROM scans WHERE id = ?`)
    .get(Number(id))

  if (!row) return null
  const result = parseJson(row.result, {})
  return { ...result, id: Number(row.id), createdAt: row.created_at }
}

// Lightweight shape for page loads: findings and metadata, but not the full
// `checks` output (grype alone can be several megabytes).
export function toScanSummary(scan) {
  if (!scan) return null
  const { checks, allFindings, ...rest } = scan
  return {
    ...rest,
    jsonUrl: `/api/scans/${scan.id}`,
    downloadUrl: `/api/scans/${scan.id}?download=1`,
  }
}
