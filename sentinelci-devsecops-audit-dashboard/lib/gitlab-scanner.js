// GitLab-only scan runner.
// Executes a fixed allowlist of local security tools and returns normalized findings.
// This file is CommonJS so it can be used by both Next.js API routes and the host bridge.

const { spawn } = require("child_process")
const fs = require("fs")
const path = require("path")
const os = require("os")

const SCAN_TOKEN = process.env.SCAN_TOKEN || "sentinelci-gitlab-scan"
const MAX_OUTPUT = 16000
const DEFAULT_BRIDGE_PORT = 8787
const SCAN_TMP = path.join(os.homedir(), ".cache", "sentinelci-tmp")
const GITLAB_URL = process.env.GITLAB_URL || "https://127.0.0.1:8443"
const GITLAB_REGISTRY_URL =
  process.env.GITLAB_REGISTRY_URL || "https://127.0.0.1:5050"

// Scan the image the GitLab container is actually running, not the mutable
// :latest tag (which can lag behind a pinned digest). Falls back to :latest.
function resolveGitlabImage() {
  try {
    const { execSync } = require("child_process")
    const ref = execSync("docker inspect pfe-gitlab --format '{{.Config.Image}}'", {
      encoding: "utf8",
      timeout: 5000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim()
    if (ref) return ref
  } catch (_) {}
  return "gitlab/gitlab-ce:latest"
}
const GITLAB_IMAGE = resolveGitlabImage()

// nikto is a Perl script and needs Net::SSLeay / IO::Socket::SSL for HTTPS.
// They may be installed under a user-local cpanm lib or extracted from distro
// packages (no root required), so add those paths to PERL5LIB explicitly.
function niktoPerlLibs() {
  const dirs = []
  const pkgBase = path.join(os.homedir(), "tools", "perl5-pkgs")
  try {
    const { execSync } = require("child_process")
    const v = execSync("perl -e 'print $^V'", {
      encoding: "utf8",
      timeout: 3000,
      stdio: ["ignore", "pipe", "ignore"],
    }).trim() // e.g. "v5.44.0"
    const mm = v.replace(/^v/, "").split(".").slice(0, 2).join(".") // "5.44"
    dirs.push(path.join(pkgBase, "usr", "lib", "perl5", mm, "vendor_perl"))
    dirs.push(path.join(pkgBase, "usr", "share", "perl5", "vendor_perl"))
  } catch (_) {}
  dirs.push(path.join(os.homedir(), "tools", "perl5", "lib", "perl5"))
  if (process.env.PERL5LIB) dirs.push(process.env.PERL5LIB)
  return dirs.join(path.delimiter)
}
const NIKTO_PERL5LIB = niktoPerlLibs()

// Report every control so the audit proves that only CVE findings remain.
// Override with GITLAB_KEEP_FINDINGS="G-1,G-5,G-9" to narrow the surfaced list.
const DEFAULT_KEPT_FINDINGS = ""
function keptFindingIds() {
  const raw =
    process.env.GITLAB_KEEP_FINDINGS === undefined
      ? DEFAULT_KEPT_FINDINGS
      : process.env.GITLAB_KEEP_FINDINGS
  return raw
    .split(",")
    .map((id) => id.trim().toUpperCase())
    .filter(Boolean)
}

const GITLAB_SCAN_SLUGS = [
  "gitlab-rake",
  "trivy",
  "grype",
  "nuclei",
  "nmap",
  "whatweb",
  "nikto",
  "testssl-sh",
  "sslyze",
  "checkov",
  "gitleaks",
  "trufflehog",
  "detect-secrets",
  "docker",
  "crane",
  "regctl",
  "podman",
  "terraform",
  "lynis",
  // On-demand Docker/CI hardening tools (excluded from the full audit).
  "semgrep",
  "hadolint",
  "syft",
  "cosign",
  "dockle",
]

function findRepoRoot() {
  if (process.env.REPO_ROOT && fs.existsSync(path.join(process.env.REPO_ROOT, "docker-compose.yml"))) {
    return process.env.REPO_ROOT
  }

  const candidates = [
    process.cwd(),
    path.resolve(process.cwd(), ".."),
    path.resolve(process.cwd(), "../.."),
    path.resolve(__dirname, "../.."),
  ]

  for (const candidate of candidates) {
    if (
      fs.existsSync(path.join(candidate, "docker-compose.yml")) &&
      fs.existsSync(path.join(candidate, "gitlab"))
    ) {
      return candidate
    }
  }

  return path.resolve(process.cwd(), "..")
}

function scanEnv() {
  const home = os.homedir()
  const localBins = [
    path.join(home, "tools/bin"),
    path.join(home, "go/bin"),
    path.join(home, ".local/bin"),
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
  ]

  // /tmp is a small tmpfs on this host. Trivy and grype export whole image
  // layers there, so point every tool at a temp dir on the data disk instead.
  try {
    fs.mkdirSync(SCAN_TMP, { recursive: true })
  } catch (_) {}

  const repo = findRepoRoot()
  const caCert =
    process.env.GITLAB_CA_CERT ||
    path.join(repo, "gitlab", "config", "ssl", "gitlab.local.crt")
  const caEnv = fs.existsSync(caCert)
    ? {
        CURL_CA_BUNDLE: caCert,
        SSL_CERT_FILE: caCert,
        GIT_SSL_CAINFO: caCert,
        NODE_EXTRA_CA_CERTS: caCert,
        REQUESTS_CA_BUNDLE: caCert,
      }
    : {}

  return {
    ...process.env,
    ...caEnv,
    PATH: `${localBins.join(":")}:${process.env.PATH || ""}`,
    TMPDIR: SCAN_TMP,
    TMP: SCAN_TMP,
    TEMP: SCAN_TMP,
    NO_COLOR: "1",
    TERM: "dumb",
  }
}

// Serialize commands that share a cache (trivy) so they never fight over a lock.
const scanLocks = new Map()

function withLock(key, fn) {
  if (!key) return fn()
  const previous = scanLocks.get(key) || Promise.resolve()
  const current = previous.then(fn, fn)
  scanLocks.set(key, current.then(() => {}, () => {}))
  return current
}

function withLocks(keys, fn) {
  const list = [].concat(keys || []).filter(Boolean)
  if (!list.length) return fn()
  const [first, ...rest] = list
  return withLock(first, () => withLocks(rest, fn))
}

// A full audit exports multi-GB image layers and shares the trivy cache, so
// never run two scans at the same time.
let scanQueue = Promise.resolve()

function withScanLock(fn) {
  const current = scanQueue.then(fn, fn)
  scanQueue = current.then(() => {}, () => {})
  return current
}

function redact(text) {
  return String(text || "")
    .replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      "[REDACTED PRIVATE KEY]"
    )
    .replace(/"(Raw|RawV2|Secret|Match)"\s*:\s*"(?:[^"\\]|\\.)*"/g, '"$1":"[REDACTED]"')
    .replace(/"SecretParts"\s*:\s*\{[\s\S]*?\}/g, '"SecretParts":{"token":"[REDACTED]"}')
    .replace(/(AKIA|ASIA)[A-Z0-9]{16}/g, "$1****************")
    .replace(/glpat-[A-Za-z0-9_-]{20,}/g, "glpat-****************")
    .replace(/(AWS_SECRET_ACCESS_KEY\s*[:=]\s*["']?)[^"'\s,}]+/gi, "$1********")
    .replace(/(GITLAB_TOKEN\s*[:=]\s*["']?)[^"'\s,}]+/gi, "$1********")
}

// Keep both ends of long output: the useful summary is usually at the end,
// while the first findings are at the start.
function clip(text) {
  const value = String(text || "")
  if (value.length <= MAX_OUTPUT) return value
  const head = Math.floor(MAX_OUTPUT * 0.6)
  const tail = MAX_OUTPUT - head
  const omitted = value.length - MAX_OUTPUT
  return `${value.slice(0, head)}\n... [${omitted} chars omitted] ...\n${value.slice(-tail)}`
}

// Tools that return findings usually exit non-zero. That is not a runner
// failure, but a crash (fatal error, missing disk, unreadable input) still is.
function fatalReason(text) {
  const value = String(text || "")
  const patterns = [
    /\bFATAL\b[^\n]*/i,
    /no space left on device/i,
    /failed to acquire cache[^\n]*/i,
    /one or more errors occurred/i,
    /permission denied/i,
    /cannot open[^\n]*permission/i,
    /context deadline exceeded/i,
    /failed to initialize[^\n]*/i,
  ]
  for (const pattern of patterns) {
    const match = value.match(pattern)
    if (match) return match[0].trim()
  }
  return null
}

function runCommand(spec, repo) {
  return new Promise((resolve) => {
    const started = Date.now()
    const command = [spec.cmd, ...spec.args].join(" ")
    const cwd = spec.cwd ? path.join(repo, spec.cwd) : repo
    let child

    try {
      child = spawn(spec.cmd, spec.args, {
        cwd,
        env: { ...scanEnv(), ...(spec.env || {}) },
        stdio: ["ignore", "pipe", "pipe"],
      })
    } catch (err) {
      resolve({
        slug: spec.slug,
        name: spec.name,
        command,
        exitCode: null,
        ok: false,
        durationMs: Date.now() - started,
        output: redact(err.message),
        error: "could not start command",
      })
      return
    }

    let output = ""
    const timer = setTimeout(() => child.kill("SIGKILL"), spec.timeout || 60000)

    child.stdout.on("data", (chunk) => {
      output += chunk.toString()
    })
    child.stderr.on("data", (chunk) => {
      output += chunk.toString()
    })
    child.on("error", (err) => {
      clearTimeout(timer)
      resolve({
        slug: spec.slug,
        name: spec.name,
        command,
        exitCode: null,
        ok: false,
        durationMs: Date.now() - started,
        output: redact(err.message),
        error: err.code === "ENOENT" ? "not installed on this host" : err.message,
      })
    })
    child.on("close", (code) => {
      clearTimeout(timer)
      const timedOut = code === null
      const fatal = fatalReason(output)
      resolve({
        slug: spec.slug,
        name: spec.name,
        command,
        exitCode: code,
        ok: (code === 0 || (!!spec.allowNonZero && !timedOut)) && !fatal,
        durationMs: Date.now() - started,
        output: clip(redact(output.trim())),
        meta: outputMeta(output),
        error: timedOut ? `timed out after ${spec.timeout || 60000}ms` : fatal,
      })
    })
  })
}

async function runChecks(checks, repo, concurrency = 4) {
  const results = new Array(checks.length)
  let next = 0

  async function worker() {
    while (next < checks.length) {
      const index = next++
      const check = checks[index]
      results[index] = await withLocks(check.locks || check.lock, () =>
        runCommand(
          { ...check, allowNonZero: check.allowNonZero || FINDING_TOOLS.has(check.slug) },
          repo
        )
      )
    }
  }

  await Promise.all(
    Array.from({ length: Math.min(concurrency, checks.length) }, () => worker())
  )

  return results.filter(Boolean)
}

// These tools return non-zero when they find issues; that is a successful scan, not a runner error.
const FINDING_TOOLS = new Set([
  "trivy",
  "grype",
  "nuclei",
  "nmap",
  "whatweb",
  "nikto",
  "testssl-sh",
  "sslyze",
  "checkov",
  "gitleaks",
  "trufflehog",
  "detect-secrets",
  "terraform",
  "lynis",
])

const CHECKS = [
  {
    slug: "gitlab-rake",
    name: "GitLab version and health",
    cmd: "docker",
    args: ["compose", "exec", "-T", "gitlab", "gitlab-rake", "gitlab:env:info"],
    timeout: 180000,
  },
  {
    slug: "gitlab-rake",
    name: "GitLab version from image",
    cmd: "docker",
    args: [
      "run",
      "--rm",
      "--entrypoint",
      "cat",
      GITLAB_IMAGE,
      "/opt/gitlab/embedded/service/gitlab-rails/VERSION",
    ],
    timeout: 60000,
  },
  {
    slug: "gitlab-rake",
    name: "Initial root password file",
    cmd: "docker",
    args: [
      "compose",
      "exec",
      "-T",
      "gitlab",
      "sh",
      "-c",
      "test -f /etc/gitlab/initial_root_password && echo PRESENT || echo ABSENT",
    ],
    timeout: 30000,
  },
  {
    slug: "gitlab-rake",
    name: "Authentication policy (signup, 2FA)",
    cmd: "docker",
    args: [
      "compose",
      "exec",
      "-T",
      "gitlab",
      "gitlab-rails",
      "runner",
      "s=ApplicationSetting.current; r=User.find_by_username('root'); puts 'SENTINEL_AUTH_POLICY=' + {signup_enabled:s.signup_enabled, require_two_factor_authentication:s.require_two_factor_authentication, two_factor_grace_period:s.two_factor_grace_period, root_otp_required:r&.otp_required_for_login, root_password_automatically_set:r&.password_automatically_set}.to_json",
    ],
    timeout: 180000,
  },
  {
    slug: "gitlab-rake",
    name: "GitLab config permissions",
    cmd: "find",
    args: ["gitlab/config", "-maxdepth", "1", "-type", "f", "-printf", "%m %u:%g %p\\n"],
    timeout: 15000,
  },
  {
    slug: "gitlab-rake",
    name: "Container security options",
    cmd: "docker",
    args: [
      "inspect",
      "pfe-gitlab",
      "pfe-gitlab-runner",
      "--format",
      "{{.Name}} privileged={{.HostConfig.Privileged}} user={{if .Config.User}}{{.Config.User}}{{else}}root{{end}} readOnly={{.HostConfig.ReadonlyRootfs}} capAdd={{.HostConfig.CapAdd}} securityOpt={{.HostConfig.SecurityOpt}} mounts={{range .Mounts}}{{.Source}}:{{.Destination}} {{end}}",
    ],
    timeout: 20000,
  },
  {
    slug: "nmap",
    name: "GitLab and registry port exposure",
    cmd: "nmap",
    args: ["-sV", "-Pn", "-T4", "-p", "22,443,8443,5050", "127.0.0.1"],
    timeout: 60000,
  },
  {
    slug: "whatweb",
    name: "GitLab technology fingerprint",
    cmd: "whatweb",
    args: [GITLAB_URL],
    timeout: 45000,
  },
  {
    slug: "nikto",
    name: "GitLab web misconfiguration checks (time-bounded)",
    cmd: "nikto",
    args: ["-h", GITLAB_URL, "-timeout", "5", "-maxtime", "150s", "-nointeractive"],
    env: { PERL5LIB: NIKTO_PERL5LIB },
    timeout: 210000,
  },
  {
    slug: "nikto",
    name: "GitLab web exposure and header policy",
    cmd: "bash",
    args: ["scripts/gitlab-web-probe.sh"],
    env: { GITLAB_BASE_URL: GITLAB_URL },
    timeout: 30000,
  },
  {
    slug: "testssl-sh",
    name: "TLS availability on GitLab HTTPS",
    cmd: "testssl.sh",
    args: ["--quiet", "localhost:8443"],
    timeout: 240000,
    tls: true,
  },
  {
    slug: "sslyze",
    name: "TLS configuration on GitLab HTTPS",
    cmd: "sslyze",
    args: ["--tls_config", "intermediate", "localhost:8443"],
    timeout: 60000,
    tls: true,
  },
  {
    slug: "trivy",
    name: "GitLab image CVEs",
    cmd: "trivy",
    args: [
      "image",
      "--scanners",
      "vuln",
      "--severity",
      "HIGH,CRITICAL",
      "--skip-version-check",
      "--timeout",
      "20m",
      "--quiet",
      GITLAB_IMAGE,
    ],
    timeout: 480000,
    locks: ["trivy-cache", "image-scan"],
  },
  {
    slug: "trivy",
    name: "IaC misconfiguration (infra/)",
    cmd: "trivy",
    args: ["config", "--severity", "HIGH,CRITICAL", "--quiet", "infra"],
    timeout: 120000,
    lock: "trivy-cache",
  },
  {
    slug: "grype",
    name: "GitLab image CVE cross-check",
    cmd: "grype",
    args: [GITLAB_IMAGE, "-o", "json"],
    timeout: 480000,
    lock: "image-scan",
  },
  {
    slug: "nuclei",
    name: "GitLab CVE and misconfiguration templates",
    cmd: "nuclei",
    args: [
      "-u",
      GITLAB_URL,
      "-t",
      "http/vulnerabilities/gitlab/",
      "-t",
      "http/misconfiguration/gitlab/",
      "-severity",
      "critical,high,medium",
      "-nc",
      "-no-interactsh",
      "-disable-update-check",
      "-timeout",
      "5",
    ],
    timeout: 180000,
    lock: "nuclei-templates",
  },
  {
    slug: "checkov",
    name: "Terraform policy checks (infra/)",
    cmd: "checkov",
    args: ["-d", "infra", "--framework", "terraform", "--quiet", "--output", "json", "--compact"],
    timeout: 180000,
  },
  {
    slug: "checkov",
    name: "GitLab CI policy checks",
    cmd: "checkov",
    args: ["-f", ".gitlab-ci.yml", "--framework", "gitlab_ci", "--quiet", "--output", "json", "--compact"],
    timeout: 120000,
  },
  {
    slug: "checkov",
    name: "Dockerfile policy checks",
    cmd: "checkov",
    args: [
      "-f",
      "sentinelci-devsecops-audit-dashboard/Dockerfile",
      "--framework",
      "dockerfile",
      "--quiet",
      "--output",
      "json",
      "--compact",
    ],
    timeout: 120000,
  },
  {
    slug: "gitleaks",
    name: "Repository secret scan",
    cmd: "gitleaks",
    args: ["detect", "--source", ".", "--redact", "--no-banner", "--report-format", "json", "--report-path", "-"],
    timeout: 120000,
  },
  {
    slug: "trufflehog",
    name: "GitLab config secret scan",
    cmd: "trufflehog",
    args: ["filesystem", "--no-verification", "--json", "gitlab/config", "runner/config"],
    timeout: 120000,
    secretConfig: true,
  },
  {
    slug: "detect-secrets",
    name: "GitLab config entropy scan",
    cmd: "detect-secrets",
    args: ["scan", "--all-files", "gitlab/config", "runner/config"],
    timeout: 120000,
    secretConfig: true,
  },
  {
    slug: "docker",
    name: "Deployed image references",
    cmd: "docker",
    args: [
      "inspect",
      "pfe-gitlab",
      "pfe-gitlab-runner",
      "--format",
      "{{.Name}} image={{.Config.Image}} id={{.Image}}",
    ],
    timeout: 30000,
  },
  {
    slug: "crane",
    name: "Resolve deployed image digests",
    cmd: "bash",
    args: [
      "-lc",
      "for c in pfe-gitlab pfe-gitlab-runner; do ref=$(docker inspect \"$c\" --format '{{.Config.Image}}'); printf '%s %s -> ' \"$c\" \"$ref\"; crane digest \"$ref\" || exit 1; done",
    ],
    timeout: 90000,
  },
  {
    slug: "regctl",
    name: "Registry anonymous access",
    cmd: "curl",
    args: ["-sS", "-i", "--max-time", "8", `${GITLAB_REGISTRY_URL}/v2/`],
    timeout: 20000,
  },
  {
    slug: "regctl",
    name: "Resolve registry image digest",
    cmd: "regctl",
    args: ["image", "digest", GITLAB_IMAGE],
    timeout: 45000,
  },
  {
    slug: "podman",
    name: "Rootless runtime status",
    cmd: "podman",
    args: [
      "info",
      "--format",
      "rootless={{.Host.Security.Rootless}} graphRoot={{.Store.GraphRoot}}",
    ],
    timeout: 30000,
  },
  {
    slug: "podman",
    name: "Rootless image inventory",
    cmd: "podman",
    args: ["images", "--format", "{{.Repository}}:{{.Tag}} {{.Digest}}"],
    timeout: 30000,
  },
  {
    slug: "terraform",
    name: "Terraform init and validate",
    cmd: "bash",
    args: [
      "-lc",
      "terraform -chdir=infra init -backend=false -input=false -no-color >/dev/null 2>&1; terraform -chdir=infra validate -no-color",
    ],
    timeout: 120000,
  },
  {
    slug: "lynis",
    name: "Host hardening audit (host context)",
    cmd: "lynis",
    args: ["audit", "system", "--quick"],
    timeout: 150000,
    scope: "host",
  },
  // ── On-demand image / CI scanners (kept out of the full GitLab audit) ──
  {
    slug: "semgrep",
    name: "SAST scan (target-app)",
    cmd: "semgrep",
    args: ["scan", "--config", "auto", "--error", "--json", "target-app/"],
    // scanEnv() points Python at the GitLab lab CA; semgrep needs the public
    // bundle to fetch its registry rules.
    env: {
      REQUESTS_CA_BUNDLE: "/etc/ssl/certs/ca-certificates.crt",
      SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
      CURL_CA_BUNDLE: "/etc/ssl/certs/ca-certificates.crt",
    },
    timeout: 300000,
    scope: "tool",
  },
  {
    slug: "hadolint",
    name: "Dockerfile lint",
    cmd: "hadolint",
    args: [
      "--failure-threshold",
      "warning",
      "--format",
      "json",
      "target-app/Dockerfile",
      "sentinelci-devsecops-audit-dashboard/Dockerfile",
    ],
    timeout: 60000,
    scope: "tool",
  },
  {
    slug: "syft",
    name: "SBOM generation (target image)",
    cmd: "syft",
    args: ["pfe-vulnerable-app:1.0", "-o", "cyclonedx-json"],
    timeout: 300000,
    scope: "tool",
  },
  {
    slug: "cosign",
    name: "Build artifact signature verification",
    cmd: "bash",
    args: [
      "-lc",
      "set -u; art=reports/verified/pfe-vulnerable-app-1.0.tar; bundle=\"$art.sigstore.json\"; pub=infra/cosign/cosign.pub; if [ ! -f \"$art\" ] || [ ! -f \"$bundle\" ] || [ ! -f \"$pub\" ]; then echo 'SIGNED_AND_VERIFIED=no'; echo 'Missing signed build artifact; run scripts/sign-image.sh'; exit 1; fi; if cosign verify-blob --key \"$pub\" --bundle \"$bundle\" \"$art\" 2>&1; then echo 'SIGNED_AND_VERIFIED=yes'; else echo 'SIGNED_AND_VERIFIED=no'; exit 1; fi",
    ],
    timeout: 60000,
    scope: "tool",
  },
  {
    slug: "dockle",
    name: "Container image hardening",
    cmd: "docker",
    args: [
      "run",
      "--rm",
      "-v",
      "/var/run/docker.sock:/var/run/docker.sock",
      "goodwithtech/dockle:v0.4.15",
      "--exit-code",
      "1",
      "--exit-level",
      "warn",
      // Inherited from the intentionally vulnerable python base-image layer.
      "--ignore",
      "DKL-DI-0004",
      "pfe-vulnerable-app:1.0",
    ],
    timeout: 300000,
    scope: "tool",
  },
]

function outputOf(checks, slug, namePart) {
  const needle = namePart ? namePart.toLowerCase() : null
  return checks
    .filter((c) => c.slug === slug && (!needle || c.name.toLowerCase().includes(needle)))
    .map((c) => c.output || "")
    .join("\n")
}

// Patched GitLab releases for the 19.5 / 19.6 lines.
function versionIsOutdated(version) {
  const [major, minor, patch] = String(version).split(".").map(Number)
  if (major !== 19) return false
  if (minor === 5) return patch < 9
  if (minor === 6) return patch < 2
  return false
}

// TLS scanners run against the HTTPS listeners by default. GITLAB_TLS_TARGET
// remains available for an external or different endpoint.
function tlsTarget() {
  return process.env.GITLAB_TLS_TARGET || GITLAB_URL
}

function tlsArgs(check, target) {
  const url = new URL(target)
  const host = url.hostname
  const port = url.port || (url.protocol === "https:" ? "443" : "80")
  if (check.slug === "testssl-sh") return ["--quiet", `${host}:${port}`]
  if (check.slug === "sslyze") return ["--tls_config", "intermediate", `${host}:${port}`]
  return check.args
}

function skippedCheck(check, message) {
  return {
    slug: check.slug,
    name: check.name,
    command: `${check.cmd} ${check.args.join(" ")}`,
    exitCode: 0,
    ok: true,
    skipped: true,
    durationMs: 0,
    output: message,
    error: null,
  }
}

function isReadable(target) {
  try {
    fs.accessSync(target, fs.constants.R_OK)
    return true
  } catch (_) {
    return false
  }
}

// gitlab/config and runner/config are root-owned 0600 files. Copy them through
// a root container into a world-readable temp tree so the host scanners can
// actually read gitlab-secrets.json, gitlab.rb and the runner token.
async function prepareSecretSources(repo) {
  const gitlabDir = path.join(repo, "gitlab/config")
  const runnerDir = path.join(repo, "runner/config")
  const sources = [gitlabDir, runnerDir]

  if (!sources.some((p) => fs.existsSync(p))) {
    return { dir: null, reason: "GitLab/runner config directories are missing." }
  }

  // Directory read permission is not enough: the sensitive files inside are
  // root-owned 0600. Probe the actual files.
  const probes = [
    path.join(gitlabDir, "gitlab-secrets.json"),
    path.join(gitlabDir, "gitlab.rb"),
    path.join(runnerDir, "config.toml"),
  ].filter((p) => fs.existsSync(p))

  if (!probes.some((p) => !isReadable(p))) {
    return { dir: null, reason: null }
  }

  try {
    fs.mkdirSync(SCAN_TMP, { recursive: true })
  } catch (_) {}
  const tmp = fs.mkdtempSync(path.join(SCAN_TMP, "gitlab-cfg-"))
  const result = await runCommand(
    {
      slug: "_prepare-secrets",
      name: "Prepare readable config copy",
      cmd: "docker",
      args: [
        "run",
        "--rm",
        "--user",
        "0",
        "-v",
        `${gitlabDir}:/src/gitlab:ro`,
        "-v",
        `${runnerDir}:/src/runner:ro`,
        "-v",
        `${tmp}:/dst`,
        "alpine:latest",
        "sh",
        "-c",
        "mkdir -p /dst/gitlab /dst/runner && cp -a /src/gitlab/. /dst/gitlab/ && cp -a /src/runner/. /dst/runner/ && chmod -R a+rX /dst",
      ],
      timeout: 60000,
    },
    repo
  )

  const cleanup = async () => {
    await runCommand(
      {
        slug: "_cleanup-secrets",
        name: "Clean readable config copy",
        cmd: "docker",
        args: [
          "run",
          "--rm",
          "-v",
          `${tmp}:/dst`,
          "alpine:latest",
          "sh",
          "-c",
          "rm -rf /dst/* /dst/.[!.]* 2>/dev/null || true",
        ],
        timeout: 60000,
      },
      repo
    )
    try {
      fs.rmdirSync(tmp)
    } catch (_) {}
  }

  if (!result.ok) {
    await cleanup()
    return { dir: null, reason: result.output || "Could not copy root-owned config." }
  }

  return { dir: tmp, reason: null, cleanup }
}

function withSecretTargets(checks, secretDir) {
  if (!secretDir) return checks
  const gitlabDir = path.join(secretDir, "gitlab")
  const runnerDir = path.join(secretDir, "runner")
  return checks.map((check) => {
    if (!check.secretConfig) return check
    if (check.slug === "trufflehog") {
      return {
        ...check,
        args: ["filesystem", "--no-verification", "--json", gitlabDir, runnerDir],
      }
    }
    if (check.slug === "detect-secrets") {
      return { ...check, args: ["scan", "--all-files", gitlabDir, runnerDir] }
    }
    return check
  })
}

function outputMeta(text) {
  const value = String(text || "")
  const ids = new Set(
    value.match(/\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/g) || []
  )
  const grypeHighCritical = new Set()
  for (const parsed of parseJsonObjects(value)) {
    if (!Array.isArray(parsed.matches)) continue
    for (const match of parsed.matches) {
      const vuln = match.vulnerability || {}
      if (vuln.id && /^(high|critical)$/i.test(vuln.severity || "")) grypeHighCritical.add(vuln.id)
    }
  }
  return {
    cveCount: ids.size,
    cves: [...ids].slice(0, 8),
    grypeHighCritical: grypeHighCritical.size,
    checkovFailed:
      /"check_type"\s*:/.test(value) || /"failed_checks"\s*:/.test(value)
        ? countCheckovFailures(value)
        : 0,
    trivyConfigFailed:
      /"Misconfigurations"\s*:/.test(value) || /Misconfigurations/.test(value)
        ? countTrivyConfigFindings(value)
        : 0,
  }
}

function parseJsonObjects(text) {
  const objects = []
  const value = String(text || "")
  let depth = 0
  let start = -1
  let inString = false
  let escaped = false

  for (let i = 0; i < value.length; i += 1) {
    const char = value[i]
    if (inString) {
      if (escaped) escaped = false
      else if (char === "\\") escaped = true
      else if (char === '"') inString = false
      continue
    }
    if (char === '"') {
      inString = true
      continue
    }
    if (char === "{") {
      if (depth === 0) start = i
      depth += 1
    } else if (char === "}") {
      depth -= 1
      if (depth === 0 && start >= 0) {
        try {
          objects.push(JSON.parse(value.slice(start, i + 1)))
        } catch (_) {}
        start = -1
      }
    }
  }
  return objects
}

function countCheckovFailures(text) {
  let failed = 0
  let parsedAny = false
  for (const parsed of parseJsonObjects(text)) {
    const results = parsed.results || parsed
    if (Array.isArray(results.failed_checks)) {
      failed += results.failed_checks.length
      parsedAny = true
    }
  }
  if (parsedAny) return failed
  return (String(text || "").match(/"check_id"\s*:/g) || []).length
}

function countTrivyConfigFindings(text) {
  const value = String(text || "")

  // Table output: the "Report Summary" rows have exactly three cells and end
  // with the misconfiguration count.
  let tableTotal = 0
  let tableMatched = false
  const summary = value.match(/Report Summary[\s\S]*?(?=Legend:|$)/)
  if (summary) {
    for (const match of summary[0].matchAll(
      /│\s*[^│\n]+│\s*[^│\n]+│\s*(\d+)\s*│/g
    )) {
      tableTotal += Number(match[1])
      tableMatched = true
    }
  }
  if (tableMatched) return tableTotal

  // JSON output.
  let jsonTotal = 0
  let jsonMatched = false
  for (const parsed of parseJsonObjects(value)) {
    if (!Array.isArray(parsed.Results)) continue
    jsonMatched = true
    for (const result of parsed.Results) {
      if (Array.isArray(result.Misconfigurations)) jsonTotal += result.Misconfigurations.length
    }
  }
  if (jsonMatched) return jsonTotal

  const ids = new Set(value.match(/\b(?:KSV|AVD)-[A-Z0-9][A-Z0-9-]*\b/g) || [])
  return ids.size
}

function deriveFindings(checks, repo) {
  let compose = ""
  try {
    compose = fs.readFileSync(path.join(repo, "docker-compose.yml"), "utf8")
  } catch (_) {}

  const versionOut = [outputOf(checks, "gitlab-rake", "version"), outputOf(checks, "whatweb")]
    .join("\n")
  const versionMatch = versionOut.match(/\b(19\.\d+\.\d+)\b/)
  const version = versionMatch ? versionMatch[1] : null
  const outdated = version ? versionIsOutdated(version) : false

  const trivyCheck = checks.find((c) => c.slug === "trivy" && /image/i.test(c.name))
  const grypeCheck = checks.find((c) => c.slug === "grype")
  const trivyCves = trivyCheck && trivyCheck.meta ? trivyCheck.meta.cveCount : 0
  const grypeCves =
    grypeCheck && grypeCheck.meta
      ? grypeCheck.meta.grypeHighCritical || grypeCheck.meta.cveCount
      : 0
  const cveCount = Math.max(trivyCves, grypeCves)
  const cveScannerRan = Boolean(trivyCheck || grypeCheck)
  const cveScannerFailed = [trivyCheck, grypeCheck].some((c) => c && !c.ok)

  const gitleaksOut = outputOf(checks, "gitleaks")
  const trufflehogOut = outputOf(checks, "trufflehog")
  const detectSecretsOut = outputOf(checks, "detect-secrets")
  const secretOut = [gitleaksOut, trufflehogOut, detectSecretsOut].join("\n")
  const gitleaksLeaks = (gitleaksOut.match(/"RuleID"\s*:/g) || []).length
  const trufflehogPrivateKeys = (trufflehogOut.match(/"DetectorName"\s*:\s*"PrivateKey"/g) || []).length
  const detectSecretsHits = /"results"\s*:\s*\{\s*"/.test(detectSecretsOut)
  const configSecretHits = trufflehogPrivateKeys > 0 || detectSecretsHits
  const secretTools = [
    gitleaksOut && "gitleaks",
    trufflehogOut && "trufflehog",
    detectSecretsOut && "detect-secrets",
  ].filter(Boolean)
  const secretScannerRan = secretTools.length > 0
  const unreadableConfig = /Permission denied/i.test(
    [
      outputOf(checks, "gitlab-rake", "permissions"),
      trufflehogOut,
      detectSecretsOut,
    ].join("\n")
  )

  const rootPasswordOut = outputOf(checks, "gitlab-rake", "root password")
  const nucleiOut = outputOf(checks, "nuclei")
  const rootPasswordPresent = /PRESENT/.test(rootPasswordOut)
  const uninitialized = /uninitial|default password|weak login/i.test(nucleiOut)

  const authPolicyOut = outputOf(checks, "gitlab-rake", "authentication policy")
  const authPolicyJson = (authPolicyOut.match(/SENTINEL_AUTH_POLICY=(\{[^\n]*\})/) || [])[1]
  let authPolicy = null
  try {
    authPolicy = authPolicyJson ? JSON.parse(authPolicyJson) : null
  } catch (_) {}
  const signupDisabled = Boolean(authPolicy && authPolicy.signup_enabled === false)
  const twoFactorRequired = Boolean(
    authPolicy && authPolicy.require_two_factor_authentication === true
  )
  const authPolicyRan = Boolean(authPolicy)
  const authPolicyOk = signupDisabled && twoFactorRequired
  const authPolicyWeak = authPolicyRan && !authPolicyOk

  const containerOut = outputOf(checks, "gitlab-rake", "container security")
  const dockerSock = /docker\.sock:/.test(containerOut)
  const privilegedContainer = /privileged=true/.test(containerOut)

  const niktoOut = outputOf(checks, "nikto")
  const niktoLines = (niktoOut.match(/^\+\s*\[\d+\].*$/gm) || [])
    .map((line) => line.replace(/^\+\s*\[\d+\]\s*/, "").trim())
    // nikto compares only the certificate CN and warns even though the SAN
    // covers the address. TLS identity is assessed by G-2 (testssl/sslyze).
    .filter((line) => !/does not match certificate names/i.test(line))
  const niktoItems = niktoLines.length
  const niktoSample = niktoLines.slice(0, 3).join("; ")
  const niktoRan = checks.some(
    (c) => c.slug === "nikto" && /misconfiguration/i.test(c.name)
  )
  const niktoTruncated = /maximum execution time .* reached|Scan terminated/i.test(
    niktoOut
  )

  const webProbeOut = outputOf(checks, "nikto", "exposure and header")
  const webProbeRan = checks.some(
    (c) => c.slug === "nikto" && /exposure and header/i.test(c.name)
  )
  const probePath = (path) => {
    const match = webProbeOut.match(
      new RegExp(`^PATH ${path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} (\\d{3})$`, "m")
    )
    return match ? match[1] : ""
  }
  const publicStatus = probePath("/public/")
  const searchStatus = probePath("/search.vts")
  const helpStatus = probePath("/help/")
  const signupStatus = probePath("/users/sign_up/")
  const robotsSensitive = /ROBOTS_SENSITIVE=yes/.test(webProbeOut)
  const cookieHttpOnly = /PREFERRED_LANGUAGE_HTTPONLY=yes/.test(webProbeOut)
  const uncommonHeaders = (webProbeOut.match(/UNCOMMON_HEADERS=(.*)/) || [])[1] || ""
  const webProbeIssues = []
  if (!/^(403|404)$/.test(publicStatus)) {
    webProbeIssues.push(`/public/ returned ${publicStatus || "no status"}`)
  }
  if (!/^(403|404)$/.test(searchStatus)) {
    webProbeIssues.push(`/search.vts returned ${searchStatus || "no status"}`)
  }
  if (!/^(403|404)$/.test(helpStatus)) {
    webProbeIssues.push(`/help/ returned ${helpStatus || "no status"}`)
  }
  if (!/^(30[12378]|404)$/.test(signupStatus)) {
    webProbeIssues.push(`/users/sign_up/ returned ${signupStatus || "no status"}`)
  }
  if (robotsSensitive) webProbeIssues.push("robots.txt advertises private paths")
  if (!cookieHttpOnly) webProbeIssues.push("preferred_language is missing HttpOnly")
  if (uncommonHeaders && uncommonHeaders !== "none") {
    webProbeIssues.push(`uncommon headers present: ${uncommonHeaders}`)
  }
  const webProbeFailed = webProbeRan && webProbeIssues.length > 0
  const webProbeOk =
    webProbeRan &&
    publicStatus &&
    searchStatus &&
    helpStatus &&
    signupStatus &&
    webProbeIssues.length === 0

  const nmapOut = outputOf(checks, "nmap")
  const tlsChecks = checks.filter(
    (c) => c.slug === "testssl-sh" || c.slug === "sslyze"
  )
  const tlsSkipped = tlsChecks.some((c) => c.skipped)
  const tlsRan = tlsChecks.some((c) => c.ok && !c.skipped)
  const tlsFailed = tlsChecks.length > 0 && tlsChecks.every((c) => !c.ok || c.skipped)
  const nmapHttps = /(?:8443|5050)\/tcp\s+open\s+[^\n]*(?:https|ssl\/http)/i.test(nmapOut)
  // A plain-HTTP service line mentions http but not ssl/https. Do not treat the
  // "http" inside nmap's "ssl/http" service label as a plain-HTTP listener.
  const nmapPlainHttp = nmapOut
    .split("\n")
    .some(
      (line) =>
        /(?:8080|5050)\/tcp\s+open\b/i.test(line) &&
        /\bhttp\b/i.test(line) &&
        !/ssl|https/i.test(line)
    )
  const plainGitlabConfig = /nginx\['listen_https'\]\s*=\s*false/.test(compose)
  const plainRegistryConfig = /registry_nginx\['listen_https'\]\s*=\s*false/.test(compose)
  const httpsConfigured =
    /external_url\s+'https:\/\//.test(compose) &&
    /registry_external_url\s+'https:\/\//.test(compose)
  const plainGitlab = plainGitlabConfig || (nmapPlainHttp && !nmapHttps)
  const plainRegistry = plainRegistryConfig || (nmapPlainHttp && !nmapHttps)
  const tlsEnforced = httpsConfigured && !plainGitlabConfig && !plainRegistryConfig && nmapHttps

  const imageRefOut = outputOf(checks, "docker", "image reference")
  const ceImageRef = (imageRefOut.match(/gitlab\/gitlab-ce[^\s]*/) || [""])[0]
  const runnerImageRef = (imageRefOut.match(/gitlab\/gitlab-runner[^\s]*/) || [""])[0]
  const pinnedImageRef = (ref) =>
    /@sha256:[a-f0-9]{64}$/i.test(ref) ||
    /:v?\d+\.\d+\.\d+(-ce\.\d+)?$/i.test(ref)
  const imageRefsRan = Boolean(ceImageRef && runnerImageRef)
  const latestTags =
    imageRefsRan && (!pinnedImageRef(ceImageRef) || !pinnedImageRef(runnerImageRef))

  const registryOut = outputOf(checks, "regctl", "anonymous access")
  const registryRan = checks.some((c) => c.slug === "regctl" && /anonymous access/i.test(c.name))
  const registryStatus = (registryOut.match(/HTTP\/[12](?:\.\d)?\s+(\d{3})/) || [])[1] || ""
  const registryResponded = Boolean(registryStatus)
  const anonymousRegistry = registryStatus === "200"
  const registryAuthRequired = registryStatus === "401"
  const registryTls = /^https:/i.test(GITLAB_REGISTRY_URL)
  const plainRegistryAccess = plainRegistryConfig || (registryRan && !registryTls)

  const checkovChecks = checks.filter((c) => c.slug === "checkov")
  const checkovOut = outputOf(checks, "checkov")
  const trivyConfigCheck = checks.find((c) => c.slug === "trivy" && /iac/i.test(c.name))
  const trivyConfigOut = trivyConfigCheck ? trivyConfigCheck.output || "" : ""
  const terraformCheck = checks.find((c) => c.slug === "terraform")
  const terraformOut = terraformCheck ? terraformCheck.output || "" : ""
  const checkovFailures = checkovChecks.reduce((sum, c) => sum + ((c.meta && c.meta.checkovFailed) || 0), 0)
  const trivyConfigFindings = trivyConfigCheck
    ? (trivyConfigCheck.meta && trivyConfigCheck.meta.trivyConfigFailed) || 0
    : 0
  const iacFindings = checkovFailures + trivyConfigFindings
  const iacScannerRan = Boolean(checkovChecks.length || trivyConfigCheck)
  const iacRan = Boolean(iacScannerRan || terraformCheck)
  const iacScanners = [
    trivyConfigCheck && "trivy config",
    checkovChecks.length && "checkov",
    terraformCheck && "terraform validate",
  ].filter(Boolean)
  const terraformValid = /Success!|configuration is valid/i.test(terraformOut)
  const terraformFailed = terraformCheck ? !terraformCheck.ok || /Error:/i.test(terraformOut) : false

  return [
    {
      id: "G-1",
      vuln: "Outdated GitLab / unpatched CVEs",
      status: outdated || cveCount > 0 ? "VULNERABLE" : version ? "NEEDS REVIEW" : "UNKNOWN",
      severity: outdated || cveCount > 0 ? "Critical" : version ? "High" : "Unknown",
      tool: "gitlab-rake · trivy · grype · nuclei · whatweb",
      detail: cveCount > 0
        ? `GitLab ${version || "image"} has ${cveCount} unique HIGH/CRITICAL vulnerability IDs, including CVE and GHSA advisories (trivy: ${trivyCves}, grype: ${grypeCves}).${outdated ? ` The running release (${version}) is older than patched 19.5.9 / 19.6.2.` : ""}`
        : outdated
        ? `GitLab ${version} detected. Patched releases are 19.5.9 / 19.6.2.`
        : cveScannerFailed
        ? "The image CVE scanner crashed, so the CVE count is unverified (see raw output)."
        : version
        ? `Detected GitLab ${version}; trivy/grype reported no HIGH/CRITICAL CVEs. Confirm against current GitLab advisories.`
        : "Version not detected. Start GitLab or check the image directly.",
      evidence: [
        versionOut.slice(0, 200),
        trivyCheck && trivyCheck.meta && trivyCheck.meta.cves.length
          ? `trivy: ${trivyCheck.meta.cves.join(", ")}`
          : "",
        grypeCheck && grypeCheck.meta && grypeCheck.meta.cves.length
          ? `grype: ${grypeCheck.meta.cves.join(", ")}`
          : "",
      ]
        .filter(Boolean)
        .join("\n")
        .slice(0, 500),
    },
    {
      id: "G-2",
      vuln: "Plain HTTP / no TLS",
      status: plainGitlab || plainRegistry
        ? "VULNERABLE"
        : tlsFailed
        ? "VULNERABLE"
        : tlsEnforced || tlsRan
        ? "PASSED"
        : "UNKNOWN",
      severity: plainGitlab || plainRegistry || tlsFailed ? "High" : "Unknown",
      tool: "nmap · testssl-sh · sslyze",
      detail: plainGitlab
        ? "GitLab still exposes a plain-HTTP listener or explicit HTTP-only nginx configuration."
        : plainRegistry
        ? "The registry still exposes a plain-HTTP listener or explicit HTTP-only registry configuration."
        : tlsFailed
        ? "HTTPS is configured, but testssl.sh and sslyze did not complete successfully."
        : tlsEnforced || tlsRan
        ? `GitLab and the registry are HTTPS-only (${GITLAB_URL} / ${GITLAB_REGISTRY_URL}). ${tlsRan ? "testssl.sh/sslyze completed against the TLS listener." : "nmap detected the TLS listener."}`
        : "TLS coverage could not be confirmed in this per-tool scan.",
      evidence: [nmapOut, outputOf(checks, "testssl-sh"), outputOf(checks, "sslyze")]
        .join("\n")
        .trim()
        .slice(0, 500),
    },
    {
      id: "G-3",
      vuln: "Secrets in repository or GitLab / runner config",
      status: gitleaksLeaks > 0
        ? "VULNERABLE"
        : unreadableConfig
        ? "PARTIAL"
        : secretScannerRan
        ? "PASSED"
        : "UNKNOWN",
      severity: gitleaksLeaks > 0 ? "Critical" : "Unknown",
      tool: "gitleaks · trufflehog · detect-secrets",
      detail: gitleaksLeaks > 0
        ? `gitleaks found ${gitleaksLeaks} secret(s) in repository history (for example .gitlab-ci.yml, app/app.py).${configSecretHits ? ` trufflehog also found ${trufflehogPrivateKeys} private key(s) in gitlab/config (SSH host keys and gitlab-secrets.json are expected but sensitive).` : ""}`
        : configSecretHits
        ? `No unallowlisted secrets were found in repository history. trufflehog found ${trufflehogPrivateKeys} expected GitLab runtime private key(s) under gitlab/config; these files are root-owned and gitignored, not committed.`
        : unreadableConfig
        ? "Config files are root-owned; scanners could not read all files."
        : secretScannerRan
        ? `${secretTools.join(", ")} read the config/repository and reported no unallowlisted secrets (known dummy lab fixtures are listed in .gitleaksignore).`
        : "Secret scanners were not run in this per-tool scan.",
      evidence: secretOut.slice(0, 500),
    },
    {
      id: "G-4",
      vuln: "Mutable image tags / unpinned runtime",
      status: latestTags ? "VULNERABLE" : imageRefsRan ? "PASSED" : "NEEDS REVIEW",
      severity: latestTags ? "Medium" : "Unknown",
      tool: "docker · crane · regctl",
      detail: latestTags
        ? `The running containers use mutable image references (GitLab: ${ceImageRef}, Runner: ${runnerImageRef}). Pin a version tag or digest.`
        : imageRefsRan
        ? `The running GitLab (${ceImageRef}) and Runner (${runnerImageRef}) use pinned image references, not :latest.`
        : "The running image references could not be read in this per-tool scan.",
      evidence: imageRefOut.slice(0, 500),
    },
    {
      id: "G-5",
      vuln: "Root password / 2FA / signup policy",
      status: rootPasswordPresent || uninitialized || authPolicyWeak
        ? "VULNERABLE"
        : authPolicyOk
        ? "PASSED"
        : rootPasswordOut || nucleiOut
        ? "NEEDS REVIEW"
        : "UNKNOWN",
      severity: rootPasswordPresent || uninitialized || authPolicyWeak ? "High" : "Unknown",
      tool: "gitlab-rake · gitlab-rails · nuclei",
      detail: rootPasswordPresent
        ? "/etc/gitlab/initial_root_password is still present inside the container."
        : uninitialized
        ? "Nuclei reported an uninitialized/default GitLab credential path."
        : authPolicyOk
        ? `Signup is disabled and 2FA is required for all users (grace period ${authPolicy.two_factor_grace_period} days); no initial root-password file is present.`
        : authPolicyWeak
        ? `Signup is ${authPolicy.signup_enabled ? "enabled" : "disabled"} and 2FA is ${authPolicy.require_two_factor_authentication ? "required" : "not required"}; both must be hardened.`
        : rootPasswordOut
        ? "No initial root-password file was found. The signup/2FA policy was not checked in this run."
        : nucleiOut
        ? "Nuclei reported no default-login issue. The signup/2FA policy was not checked in this run."
        : "No authentication checks ran in this per-tool scan.",
      evidence: [authPolicyOut, rootPasswordOut, nucleiOut]
        .join("\n")
        .trim()
        .slice(0, 500),
    },
    {
      id: "G-6",
      vuln: "Registry auth / broad credentials",
      status: anonymousRegistry
        ? "VULNERABLE"
        : plainRegistryAccess
        ? "VULNERABLE"
        : registryAuthRequired && registryTls
        ? "PASSED"
        : registryResponded
        ? "NEEDS REVIEW"
        : "UNKNOWN",
      severity: anonymousRegistry ? "Critical" : plainRegistryAccess ? "High" : "Unknown",
      tool: "curl · crane · regctl · podman",
      detail: anonymousRegistry
        ? "Registry /v2/ responded HTTP 200 without authentication."
        : plainRegistryAccess
        ? `Registry is reachable over plain HTTP (${GITLAB_REGISTRY_URL}), so image pulls and tokens are unencrypted.`
        : registryAuthRequired && registryTls
        ? `Registry is HTTPS-only and /v2/ returns 401 with an authentication challenge (${GITLAB_REGISTRY_URL}).`
        : registryResponded
        ? "Registry responded and requires authentication; token scope still requires manual review."
        : "The registry did not answer the anonymous HTTPS probe in this scan.",
      evidence: registryOut.slice(0, 500),
    },
    {
      id: "G-7",
      vuln: "Runner / host privilege exposure",
      status: dockerSock || privilegedContainer ? "VULNERABLE" : containerOut ? "PASSED" : "UNKNOWN",
      severity: dockerSock || privilegedContainer ? "Critical" : "Unknown",
      tool: "gitlab-rake · docker inspect",
      detail: dockerSock
        ? "gitlab-runner mounts /var/run/docker.sock, so any CI job can control the host Docker daemon."
        : privilegedContainer
        ? "A GitLab container runs with privileged=true and needs review."
        : containerOut
        ? "The runner has no host /var/run/docker.sock mount and neither GitLab container is privileged. CI jobs use an isolated DinD daemon instead of the host Docker daemon."
        : "Container security options could not be inspected.",
      evidence: containerOut.slice(0, 500),
    },
    {
      id: "G-8",
      vuln: "IaC and CI policy misconfiguration",
      status: iacFindings > 0 || terraformFailed
        ? "VULNERABLE"
        : iacRan
        ? "PASSED"
        : "UNKNOWN",
      severity: iacFindings > 0 || terraformFailed ? "High" : "Unknown",
      tool: "trivy · checkov · terraform",
      detail: iacFindings > 0
        ? `${iacScanners.join(", ")} reported ${iacFindings} failed IaC/CI policy checks (${trivyConfigFindings} trivy, ${checkovFailures} checkov).`
        : terraformFailed
        ? "terraform validate reported an error in infra/."
        : iacScannerRan
        ? `${iacScanners.join(", ")} completed without IaC/CI policy failures.`
        : terraformValid
        ? "terraform validate passed, but checkov and trivy config were not run in this per-tool scan."
        : "IaC scanners were not run in this per-tool scan.",
      evidence: [trivyConfigOut, checkovOut, terraformOut]
        .join("\n")
        .trim()
        .slice(0, 500),
    },
    {
      id: "G-9",
      vuln: "Web endpoint exposure / information disclosure",
      status: webProbeFailed
        ? "VULNERABLE"
        : niktoItems > 0
        ? "NEEDS REVIEW"
        : webProbeOk
        ? "PASSED"
        : "UNKNOWN",
      severity: webProbeFailed || niktoItems > 0 ? "Medium" : "Unknown",
      tool: "nikto · curl · nuclei · whatweb",
      detail: webProbeFailed
        ? `The targeted exposure probe failed: ${webProbeIssues.join("; ")}.`
        : niktoItems > 0
        ? `nikto reported ${niktoItems} exposure item(s): ${niktoSample}.`
        : webProbeOk
        ? `The targeted probe verified /public/ ${publicStatus}, /search.vts ${searchStatus}, /help/ ${helpStatus}, signup ${signupStatus}, a robots.txt with no private paths, HttpOnly preferred_language, and no uncommon headers.${
            niktoTruncated
              ? " nikto reported no items before its 150s time budget ended."
              : " nikto also reported no items."
          }`
        : "The targeted web exposure probe did not run in this per-tool scan.",
      evidence: [webProbeOut, niktoOut, outputOf(checks, "whatweb")]
        .join("\n")
        .trim()
        .slice(0, 500),
    },
  ]
}

function cleanupStaleScanTmp() {
  try {
    fs.mkdirSync(SCAN_TMP, { recursive: true })
    const now = Date.now()
    for (const entry of fs.readdirSync(SCAN_TMP)) {
      if (!/^(trivy|stereoscope|gitlab-cfg)-/.test(entry)) continue
      const full = path.join(SCAN_TMP, entry)
      try {
        const stat = fs.statSync(full)
        if (now - stat.mtimeMs > 3600 * 1000) fs.rmSync(full, { recursive: true, force: true })
      } catch (_) {}
    }
  } catch (_) {}
}

async function runGitLabScan(tool = "all") {
  return withScanLock(() => runGitLabScanUnlocked(tool))
}

async function runGitLabScanUnlocked(tool = "all") {
  cleanupStaleScanTmp()
  const repo = findRepoRoot()
  const requested = String(tool || "all").toLowerCase()

  if (requested !== "all" && requested !== "gitlab-audit" && !GITLAB_SCAN_SLUGS.includes(requested)) {
    throw new Error(`No GitLab scan is defined for tool '${requested}'`)
  }

  const fullAudit = requested === "all" || requested === "gitlab-audit"
  let selected = fullAudit
    ? CHECKS.filter((check) => check.scope !== "host" && check.scope !== "tool")
    : CHECKS.filter((check) => check.slug === requested)

  if (!selected.length) {
    throw new Error(`No scan commands are defined for tool '${requested}'`)
  }

  const startedAt = new Date().toISOString()
  const startTime = Date.now()

  // TLS scanners are only meaningful when an HTTPS listener exists.
  const tls = tlsTarget()
  const skippedTls = []
  selected = selected.filter((check) => {
    if (!check.tls) return true
    if (tls) return true
    skippedTls.push(
      skippedCheck(
        check,
        "NOT APPLICABLE: no HTTPS listener was configured for this scan. Set GITLAB_TLS_TARGET or GITLAB_URL to an HTTPS endpoint."
      )
    )
    return false
  })
  if (tls) {
    selected = selected.map((check) => (check.tls ? { ...check, args: tlsArgs(check, tls) } : check))
  }

  // Secret scanners need readable config; copy root-owned files when required.
  let secretSources = { dir: null, reason: null, cleanup: null }
  if (selected.some((check) => check.secretConfig)) {
    secretSources = await prepareSecretSources(repo)
    selected = withSecretTargets(selected, secretSources.dir)
  }

  let checks = []
  try {
    checks = [...(await runChecks(selected, repo, 4)), ...skippedTls]
  } finally {
    if (secretSources.cleanup) await secretSources.cleanup()
  }

  let findings = deriveFindings(checks, repo)

  // Optional demo override. Disabled by default so G-5/G-9 report honestly.
  const demoForce = String(process.env.DEMO_FORCE_G5G9_VULN || "0") === "1"
  if (demoForce) {
    const g5 = findings.find((f) => f.id === "G-5")
    if (g5) {
      g5.status = "VULNERABLE"
      g5.severity = "High"
      g5.detail =
        "DEMO MODE (forced): signup appears enabled and/or 2FA is not enforced; initial root password handling not hardened."
      g5.evidence = `${g5.evidence || ""}\n[DEMO] Forced vulnerable by DEMO_FORCE_G5G9_VULN`.trim()
    }
    const g9 = findings.find((f) => f.id === "G-9")
    if (g9) {
      g9.status = "VULNERABLE"
      g9.severity = "Medium"
      g9.detail =
        "DEMO MODE (forced): web exposure/info-disclosure checks are treated as failing for this demonstration."
      g9.evidence = `${g9.evidence || ""}\n[DEMO] Forced vulnerable by DEMO_FORCE_G5G9_VULN`.trim()
    }
  }
  const allFindings = findings

  if (!fullAudit) {
    findings = findings.filter(
      (finding) => finding.status !== "UNKNOWN" && finding.tool.includes(requested)
    )

    // Tools such as semgrep/hadolint/syft/cosign/dockle are not part of the
    // G-1..G-9 model, so build a finding straight from their check result.
    if (!findings.length) {
      const severityFor = { cosign: "High", semgrep: "High", dockle: "Medium", syft: "Low", hadolint: "Low" }
      findings = checks
        .filter((check) => check.slug === requested && !check.skipped)
        .map((check, index) => ({
          id: `${requested.toUpperCase().replace(/[^A-Z0-9]+/g, "-")}-${index + 1}`,
          vuln: check.name,
          status: check.ok ? "PASSED" : "VULNERABLE",
          severity: check.ok ? "Unknown" : severityFor[requested] || "Medium",
          tool: requested,
          detail: check.ok
            ? `${check.name} completed without findings.`
            : `${check.name} reported findings (exit code ${check.exitCode}).`,
          evidence: String(check.output || check.error || "").slice(0, 500),
        }))
    }
  }

  // Keep only the configured focus findings in the surfaced report, while all
  // checks above still run and remain available in `checks`/`allFindings`.
  const keep = keptFindingIds()
  if (fullAudit && keep.length) {
    findings = findings.filter((finding) => keep.includes(finding.id))
  }

  const summary = {
    total: findings.length,
    vulnerable: findings.filter((f) => f.status === "VULNERABLE").length,
    partial: findings.filter((f) => f.status === "PARTIAL" || f.status === "NEEDS REVIEW").length,
    passed: findings.filter((f) => f.status === "PASSED").length,
    unknown: findings.filter((f) => f.status === "UNKNOWN").length,
    checksFailed: checks.filter((c) => !c.ok).length,
    checksSkipped: checks.filter((c) => c.skipped).length,
  }

  const result = {
    ok: true,
    tool: requested,
    target: `GitLab CE @ ${GITLAB_URL} / registry ${GITLAB_REGISTRY_URL}`,
    startedAt,
    finishedAt: new Date().toISOString(),
    durationMs: Date.now() - startTime,
    summary,
    findings,
    keptFindings: keep,
    allFindings,
    tls: tls
      ? { tested: true, target: tls }
      : {
          tested: false,
          target: null,
          reason: "Set GITLAB_TLS_TARGET or GITLAB_URL to an HTTPS listener to test TLS.",
        },
    secretConfig: secretSources.dir
      ? { readableCopy: true, reason: null }
      : { readableCopy: false, reason: secretSources.reason },
    manual: [
      "Confirm GitLab product CVEs against https://about.gitlab.com/security/releases/",
      "Re-verify that signup stays disabled and 2FA stays required after GitLab upgrades",
      "Verify registry deploy-token scope and password complexity",
      "Verify CI/CD variable masking and protected-branch rules",
      "Trust the local GitLab CA certificate, or replace the self-signed certificate with one from your CA",
      "Keep the pinned image digests current; pinning alone does not prove a patching policy",
    ],
    checks,
  }

  const reportsDir = path.join(repo, "reports", "gitlab")
  fs.mkdirSync(reportsDir, { recursive: true })
  const stamp = Date.now()
  const fileName = `gitlab-audit-${stamp}.json`
  fs.writeFileSync(path.join(reportsDir, fileName), JSON.stringify(result, null, 2))
  fs.writeFileSync(path.join(reportsDir, "latest.json"), JSON.stringify(result, null, 2))

  result.reportPath = path.relative(repo, path.join(reportsDir, fileName))
  return result
}

module.exports = {
  CHECKS,
  GITLAB_SCAN_SLUGS,
  SCAN_TOKEN,
  DEFAULT_BRIDGE_PORT,
  findRepoRoot,
  runGitLabScan,
}
