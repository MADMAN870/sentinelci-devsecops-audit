import { saveScan } from "../../../lib/scans"

const http = require("http")
const https = require("https")
const { runGitLabScan, SCAN_TOKEN } = require("../../../lib/gitlab-scanner")

// A full GitLab audit can run for several minutes. Node's built-in fetch
// (undici) aborts after 300s while waiting for headers, which surfaced as
// "NetworkError when attempting to fetch resource" in the browser. Use a raw
// request with no default deadline; each tool already enforces its own timeout.
function postJson(target, body, headers, timeoutMs) {
  return new Promise((resolve, reject) => {
    const url = new URL(target)
    const lib = url.protocol === "https:" ? https : http
    const data = JSON.stringify(body)

    const req = lib.request(
      {
        hostname: url.hostname,
        port: url.port || (url.protocol === "https:" ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method: "POST",
        headers: {
          ...headers,
          "Content-Type": "application/json",
          "Content-Length": Buffer.byteLength(data),
        },
      },
      (res) => {
        let raw = ""
        res.setEncoding("utf8")
        res.on("data", (chunk) => {
          raw += chunk
        })
        res.on("end", () => {
          let payload = {}
          try {
            payload = raw ? JSON.parse(raw) : {}
          } catch (_) {}
          resolve({ status: res.statusCode || 0, payload })
        })
      }
    )

    req.on("error", reject)
    if (timeoutMs > 0) {
      req.setTimeout(timeoutMs, () => {
        req.destroy(new Error(`Scan bridge did not respond within ${timeoutMs}ms`))
      })
    }
    req.write(data)
    req.end()
  })
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    res.setHeader("Allow", "POST")
    return res.status(405).json({ ok: false, message: "Method not allowed" })
  }

  if (!(req.headers.cookie || "").includes("token=")) {
    return res.status(401).json({ ok: false, message: "Login required" })
  }

  const tool = (req.body && req.body.tool) || "all"
  const bridgeUrl = process.env.GITLAB_SCAN_BRIDGE_URL
  const timeoutMs = Number(process.env.GITLAB_SCAN_TIMEOUT_MS || 0)

  try {
    let result

    if (bridgeUrl) {
      const response = await postJson(
        `${bridgeUrl.replace(/\/$/, "")}/scan`,
        { tool },
        { "x-scan-token": process.env.SCAN_TOKEN || SCAN_TOKEN },
        timeoutMs
      )

      if (response.status < 200 || response.status >= 300 || !response.payload.ok) {
        return res.status(response.status || 502).json({
          ok: false,
          message: response.payload.message || `Scan bridge returned ${response.status}`,
        })
      }
      result = response.payload
    } else {
      result = await runGitLabScan(tool)
    }

    // Persist every successful scan so each tool page can show the latest
    // findings and serve the raw JSON even after a reload.
    try {
      const scanId = saveScan(result)
      result.scanId = scanId
      result.jsonUrl = `/api/scans/${scanId}`
      result.downloadUrl = `/api/scans/${scanId}?download=1`
    } catch (saveError) {
      console.error("[scan] failed to persist scan:", saveError)
      result.persisted = false
      result.persistError = saveError.message || String(saveError)
    }

    return res.status(200).json(result)
  } catch (err) {
    return res.status(503).json({
      ok: false,
      message:
        "GitLab scan runner is unavailable. Start it with `npm run scan:gitlab` on the host, or run the dashboard locally with `npm run dev`.",
      detail: err.message || String(err),
    })
  }
}
