// Host-side bridge for the dashboard GitLab scan.
// Run this on the host (not in the dashboard container) so the dashboard can
// execute the local security tools and docker CLI through an allowlisted API.

const http = require("http")
const { runGitLabScan, SCAN_TOKEN, DEFAULT_BRIDGE_PORT } = require("../lib/gitlab-scanner")

const PORT = Number(process.env.SCAN_BRIDGE_PORT || DEFAULT_BRIDGE_PORT)
const HOST = process.env.SCAN_BRIDGE_HOST || "127.0.0.1"

function readJson(req) {
  return new Promise((resolve, reject) => {
    let body = ""
    req.on("data", (chunk) => {
      body += chunk.toString()
      if (body.length > 16384) {
        reject(new Error("Request body too large"))
        req.destroy()
      }
    })
    req.on("end", () => {
      try {
        resolve(body ? JSON.parse(body) : {})
      } catch (err) {
        reject(err)
      }
    })
    req.on("error", reject)
  })
}

const server = http.createServer(async (req, res) => {
  res.setHeader("Content-Type", "application/json")

  if (req.method === "GET" && req.url === "/health") {
    res.end(JSON.stringify({ ok: true, service: "gitlab-scan-bridge", host: HOST, port: PORT }))
    return
  }

  if (req.method !== "POST" || req.url !== "/scan") {
    res.statusCode = 404
    res.end(JSON.stringify({ ok: false, message: "Not found" }))
    return
  }

  if (req.headers["x-scan-token"] !== SCAN_TOKEN) {
    res.statusCode = 401
    res.end(JSON.stringify({ ok: false, message: "Invalid scan token" }))
    return
  }

  try {
    const body = await readJson(req)
    const result = await runGitLabScan(body.tool || "all")
    res.end(JSON.stringify(result))
  } catch (err) {
    res.statusCode = 400
    res.end(JSON.stringify({ ok: false, message: err.message || "Scan failed" }))
  }
})

server.requestTimeout = 0
server.headersTimeout = 0
server.timeout = 0
server.keepAliveTimeout = 0

server.listen(PORT, HOST, () => {
  console.log(`GitLab scan bridge listening on http://${HOST}:${PORT}`)
  console.log(`Repo root: ${require("../lib/gitlab-scanner").findRepoRoot()}`)
})
