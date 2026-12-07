import { getLatestScan, getScanTotals, toScanSummary } from "../../../lib/scans"

function isAuthed(req) {
  return (req.headers.cookie || "").includes("token=")
}

export default function handler(req, res) {
  if (req.method !== "GET") {
    res.setHeader("Allow", "GET")
    return res.status(405).json({ ok: false, message: "Method not allowed" })
  }

  if (!isAuthed(req)) {
    return res.status(401).json({ ok: false, message: "Login required" })
  }

  const tool = String(req.query.tool || "").trim().toLowerCase()
  if (!tool) {
    return res.status(400).json({ ok: false, message: "Missing tool query parameter" })
  }

  const scan = getLatestScan(tool)
  return res.status(200).json({
    ok: true,
    scan: toScanSummary(scan),
    totals: getScanTotals(tool),
  })
}
