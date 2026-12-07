// Run one GitLab scan from the host without the dashboard.
// Usage: node scripts/gitlab-scan-once.js [tool|all]

const { runGitLabScan } = require("../lib/gitlab-scanner")

const tool = process.argv[2] || "all"

runGitLabScan(tool)
  .then((result) => {
    console.log(JSON.stringify({
      tool: result.tool,
      durationMs: result.durationMs,
      summary: result.summary,
      reportPath: result.reportPath,
      findings: result.findings,
    }, null, 2))
  })
  .catch((err) => {
    console.error(err.message)
    process.exitCode = 1
  })
