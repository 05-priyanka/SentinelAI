import express from 'express'
import cors from 'cors'
import { simpleGit } from 'simple-git'
import { execFile } from 'node:child_process'
import os from 'node:os'
import path from 'node:path'
import fs from 'node:fs/promises'
import { randomUUID } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import Database from 'better-sqlite3'

const app = express()
const PORT = Number(process.env.PORT) || 5000

// Keep the database beside this file, regardless of the folder used to start the server.
const currentFilePath = fileURLToPath(import.meta.url)
const currentDirectory = path.dirname(currentFilePath)
const databasePath = path.join(currentDirectory, 'sentinel-history.sqlite')
const db = new Database(databasePath)
db.pragma('journal_mode = WAL')
db.pragma('foreign_keys = ON')

db.exec(`
  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    repository_url TEXT NOT NULL,
    scanned_at TEXT NOT NULL,
    finding_count INTEGER NOT NULL,
    severity_counts TEXT NOT NULL,
    scanner_errors TEXT NOT NULL,
    findings TEXT NOT NULL
  )
`)

type OwaspCategory = { id: string; name: string; version: string } | null
type RiskBand = 'Critical' | 'High' | 'Medium' | 'Low' | 'None'

type FindingRisk = {
  score: number
  band: Exclude<RiskBand, 'None'>
  basis: 'automated-triage'
}

type RepositoryRiskSummary = {
  score: number
  band: RiskBand
  basis: 'automated-triage'
  disclaimer: string
}

const OWASP_CWE_MAP: Record<string, string> = {
  '22': 'A01:2021', '23': 'A01:2021', '35': 'A01:2021', '59': 'A01:2021',
  '261': 'A02:2021', '310': 'A02:2021', '319': 'A02:2021', '326': 'A02:2021',
  '327': 'A02:2021', '328': 'A02:2021', '330': 'A02:2021', '331': 'A02:2021',
  '74': 'A03:2021', '77': 'A03:2021', '78': 'A03:2021', '79': 'A03:2021',
  '89': 'A03:2021', '94': 'A03:2021', '917': 'A03:2021',
  '16': 'A05:2021', '611': 'A05:2021', '614': 'A05:2021', '942': 'A05:2021',
  '1104': 'A06:2021', '287': 'A07:2021', '306': 'A07:2021', '307': 'A07:2021',
  '384': 'A07:2021', '522': 'A07:2021', '613': 'A07:2021',
  '345': 'A08:2021', '353': 'A08:2021', '494': 'A08:2021', '502': 'A08:2021', '829': 'A08:2021',
  '117': 'A09:2021', '223': 'A09:2021', '532': 'A09:2021', '778': 'A09:2021',
  '918': 'A10:2021',
}

const OWASP_NAMES: Record<string, string> = {
  'A01:2021': 'Broken Access Control', 'A02:2021': 'Cryptographic Failures',
  'A03:2021': 'Injection', 'A04:2021': 'Insecure Design',
  'A05:2021': 'Security Misconfiguration', 'A06:2021': 'Vulnerable and Outdated Components',
  'A07:2021': 'Identification and Authentication Failures',
  'A08:2021': 'Software and Data Integrity Failures',
  'A09:2021': 'Security Logging and Monitoring Failures',
  'A10:2021': 'Server-Side Request Forgery (SSRF)',
}

const OWASP_RISK_BONUS: Record<string, number> = {
  'A01:2021': 15,
  'A02:2021': 12,
  'A03:2021': 15,
  'A04:2021': 10,
  'A05:2021': 8,
  'A06:2021': 10,
  'A07:2021': 14,
  'A08:2021': 12,
  'A09:2021': 6,
  'A10:2021': 14,
}

function classifyOwasp(metadata: Record<string, unknown>): OwaspCategory {
  const raw = metadata.owasp
  const values = (Array.isArray(raw) ? raw : raw == null ? [] : [raw])
    .filter((value): value is string => typeof value === 'string')
  for (const value of values) {
    const match = value.match(/A0[1-9]|A10(?::2021)?/i)
    if (match) {
      const id = `${match[0].toUpperCase().replace(/(?=A10$)/, '')}${match[0].includes(':') ? '' : ':2021'}`
      if (OWASP_NAMES[id]) return { id, name: OWASP_NAMES[id], version: '2021' }
    }
  }
  const cweValues = Array.isArray(metadata.cwe) ? metadata.cwe : metadata.cwe == null ? [] : [metadata.cwe]
  for (const value of cweValues) {
    if (typeof value !== 'string') continue
    const match = value.match(/CWE[-:]?(\d+)/i)
    const id = match ? OWASP_CWE_MAP[match[1]] : undefined
    if (id) return { id, name: OWASP_NAMES[id], version: '2021' }
  }
  return null
}

function scoreToBand(score: number): Exclude<RiskBand, 'None'> {
  if (score >= 80) return 'Critical'
  if (score >= 55) return 'High'
  if (score >= 30) return 'Medium'
  return 'Low'
}

function calculateFindingRisk(
  severity: string,
  owaspCategory: OwaspCategory,
  metadata: Record<string, unknown>,
): FindingRisk {
  const normalized = severity.toUpperCase()
  const baseScore =
    normalized === 'CRITICAL'
      ? 85
      : normalized === 'HIGH' || normalized === 'ERROR'
        ? 70
        : normalized === 'MEDIUM' || normalized === 'WARNING'
          ? 45
          : normalized === 'LOW'
            ? 25
            : 12

  const owaspBonus = owaspCategory?.id ? (OWASP_RISK_BONUS[owaspCategory.id] ?? 6) : 0
  const hasCwe = Boolean(metadata.cwe)
  const cweBonus = hasCwe && !owaspCategory?.id ? 4 : hasCwe ? 2 : 0
  const score = Math.min(100, Math.max(5, baseScore + owaspBonus + cweBonus))

  return {
    score,
    band: scoreToBand(score),
    basis: 'automated-triage',
  }
}

type SourceLine = { line: number; text: string }
type Finding = {
  ruleId: string
  file: string
  line: number
  message: string
  severity: string
  metadata: Record<string, unknown>
  owaspCategory?: OwaspCategory
  risk?: FindingRisk
  sourceCode: SourceLine[]
}

function ensureFindingRisk(finding: Finding): FindingRisk {
  if (finding.risk && typeof finding.risk.score === 'number') {
    return finding.risk
  }
  const owasp = finding.owaspCategory ?? classifyOwasp(finding.metadata || {})
  return calculateFindingRisk(finding.severity, owasp, finding.metadata || {})
}

function calculateRepositoryRisk(findings: Finding[]): RepositoryRiskSummary {
  const disclaimer =
    'Automated prioritization score based on severity and OWASP/CWE context; not confirmed exploitability.'

  if (findings.length === 0) {
    return {
      score: 0,
      band: 'None',
      basis: 'automated-triage',
      disclaimer,
    }
  }

  const rankedScores = findings
    .map((finding) => ensureFindingRisk(finding).score)
    .sort((a, b) => b - a)

  const weights = [1.0, 0.65, 0.4, 0.25, 0.15]
  let weightedSum = 0
  let totalWeight = 0

  rankedScores.forEach((score, index) => {
    const weight = weights[index] ?? 0.1
    weightedSum += score * weight
    totalWeight += weight
  })

  const score = Math.min(100, Math.round(weightedSum / totalWeight))
  return {
    score,
    band: scoreToBand(score),
    basis: 'automated-triage',
    disclaimer,
  }
}

function severityCountsFor(findings: Finding[]) {
  const counts: Record<string, number> = {
    ERROR: 0,
    WARNING: 0,
    INFO: 0,
  }

  for (const finding of findings) {
    const severity = finding.severity.toUpperCase()
    counts[severity] = (counts[severity] || 0) + 1
  }

  return counts
}

app.use(cors())
app.use(express.json({ limit: '25kb' }))

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'healthy',
    service: 'SentinelAI Backend',
    database: 'connected',
  })
})

app.get('/api/scans', (_req, res) => {
  try {
    const limitValue = Number.parseInt(String(_req.query.limit ?? '50'), 10)
    const limit = Number.isFinite(limitValue)
      ? Math.min(Math.max(limitValue, 1), 100)
      : 50

    const rows = db.prepare(`
      SELECT id, repository_url AS repositoryUrl, scanned_at AS scannedAt,
             finding_count AS findingCount, severity_counts AS severityCounts
      FROM scans
      ORDER BY scanned_at DESC
      LIMIT ?
    `).all(limit) as Array<{
      id: string
      repositoryUrl: string
      scannedAt: string
      findingCount: number
      severityCounts: string
    }>

    res.json({
      scans: rows.map((row) => ({
        ...row,
        severityCounts: JSON.parse(row.severityCounts),
      })),
    })
  } catch (error) {
    console.error('Could not retrieve scan history:', error)
    res.status(500).json({ error: 'Could not retrieve scan history.' })
  }
})

app.get('/api/scans/:id', (req, res) => {
  try {
    const row = db.prepare(`
      SELECT id, repository_url AS repositoryUrl, scanned_at AS scannedAt,
             finding_count AS findingCount, severity_counts AS severityCounts,
             scanner_errors AS scannerErrors, findings
      FROM scans
      WHERE id = ?
    `).get(req.params.id) as
      | {
          id: string
          repositoryUrl: string
          scannedAt: string
          findingCount: number
          severityCounts: string
          scannerErrors: string
          findings: string
        }
      | undefined

    if (!row) {
      return res.status(404).json({ error: 'Scan history entry not found.' })
    }

    const parsedFindings: Finding[] = (JSON.parse(row.findings) as Finding[]).map((item) => ({
      ...item,
      owaspCategory: item.owaspCategory ?? classifyOwasp(item.metadata || {}),
      risk: ensureFindingRisk(item),
    }))

    return res.json({
      id: row.id,
      repositoryUrl: row.repositoryUrl,
      scannedAt: row.scannedAt,
      summary: {
        findings: row.findingCount,
        severityCounts: JSON.parse(row.severityCounts),
        risk: calculateRepositoryRisk(parsedFindings),
      },
      scannerErrors: JSON.parse(row.scannerErrors),
      findings: parsedFindings,
    })
  } catch (error) {
    console.error('Could not retrieve saved scan:', error)
    return res.status(500).json({ error: 'Could not retrieve saved scan.' })
  }
})

app.delete('/api/scans/:id', (req, res) => {
  try {
    const result = db.prepare('DELETE FROM scans WHERE id = ?').run(req.params.id)

    if (result.changes === 0) {
      return res.status(404).json({ error: 'Scan history entry not found.' })
    }

    return res.json({ status: 'success', message: 'Scan history entry deleted.' })
  } catch (error) {
    console.error('Could not delete scan history entry:', error)
    return res.status(500).json({ error: 'Could not delete scan history entry.' })
  }
})

type ExplainRequestBody = {
  ruleId?: string
  file?: string
  line?: number
  message?: string
  severity?: string
  owaspCategory?: OwaspCategory
  risk?: FindingRisk
  metadata?: Record<string, unknown>
  sourceCode?: SourceLine[]
}

function buildFallbackExplanation(payload: ExplainRequestBody) {
  const ruleId = payload.ruleId || 'Unknown rule'
  const file = payload.file || 'unknown-file'
  const line = payload.line ?? 1
  const message = payload.message || 'Static analysis rule matched.'
  const owaspLabel = payload.owaspCategory
    ? `${payload.owaspCategory.id} (${payload.owaspCategory.name})`
    : 'Unmapped OWASP Top 10:2021'
  const riskLabel = payload.risk
    ? `${payload.risk.score}/100 (${payload.risk.band})`
    : 'Not scored'
  const flaggedLine = payload.sourceCode?.find((entry) => entry.line === line)?.text?.trim()
  const cweText = Array.isArray(payload.metadata?.cwe)
    ? payload.metadata?.cwe.join(', ')
    : typeof payload.metadata?.cwe === 'string'
      ? payload.metadata.cwe
      : null

  const rootCause = [
    `Semgrep rule "${ruleId}" flagged ${file}:${line} (${owaspLabel}, triage risk ${riskLabel}).`,
    flaggedLine ? `Flagged statement: \`${flaggedLine}\`.` : '',
    message,
    cweText ? `Associated weakness: ${cweText}.` : '',
  ]
    .filter(Boolean)
    .join(' ')

  const suggestedFix =
    typeof payload.metadata?.fix === 'string' && payload.metadata.fix.trim()
      ? payload.metadata.fix.trim()
      : `// Inspect ${file}:${line} and validate/sanitize untrusted inputs before rendering or executing:\n` +
        (flaggedLine
          ? `// Flagged code: ${flaggedLine}\n// Enforce strict allowlist validation, safe URL scheme checks, or parameterized APIs.`
          : '// Enforce strict input validation, safe URL/scheme allowlists, or parameterized queries.')

  return {
    source: 'heuristic-fallback' as const,
    rootCause,
    impact: `If untrusted data reaches ${file}:${line} without validation or encoding, it could be abused under ${owaspLabel} depending on application context.`,
    patchedCode: suggestedFix,
    verificationSteps: [
      `Trace inputs reaching ${file}:${line} and confirm untrusted schemes or payloads are rejected.`,
      'Verify normal application behavior and run unit/integration tests.',
      'Re-run SentinelAI on the repository to confirm the finding is resolved.',
    ],
  }
}

app.post('/api/explain', async (req, res) => {
  const body = (req.body || {}) as ExplainRequestBody

  if (typeof body.ruleId !== 'string' || !body.ruleId.trim()) {
    return res.status(400).json({ error: 'A valid finding ruleId is required.' })
  }

  const fallback = buildFallbackExplanation(body)
  const apiKey = process.env.GEMINI_API_KEY?.trim()

  if (!apiKey) {
    return res.json(fallback)
  }

  const excerptText =
    Array.isArray(body.sourceCode) && body.sourceCode.length > 0
      ? body.sourceCode
          .slice(0, 15)
          .map((entry) => `${entry.line === body.line ? '>>' : '  '} ${entry.line}: ${entry.text}`)
          .join('\n')
      : 'No source excerpt available.'

  const prompt = [
    'You are an application security engineer explaining a verified Semgrep finding.',
    'Stay strictly grounded in the provided finding and source snippet. Do not invent other vulnerabilities.',
    'Return ONLY valid JSON with keys: "rootCause" (string), "impact" (string), "patchedCode" (string), "verificationSteps" (array of 3 short strings).',
    '',
    `Rule ID: ${body.ruleId}`,
    `Severity: ${body.severity || 'Unknown'}`,
    `OWASP Top 10:2021: ${body.owaspCategory ? `${body.owaspCategory.id} - ${body.owaspCategory.name}` : 'Unmapped'}`,
    `Triage Risk Score: ${body.risk ? `${body.risk.score}/100 (${body.risk.band})` : 'Unscored'}`,
    `Location: ${body.file || 'unknown'}:${body.line ?? 1}`,
    `Scanner Message: ${body.message || ''}`,
    `CWE: ${JSON.stringify(body.metadata?.cwe ?? null)}`,
    'Source Excerpt:',
    excerptText,
  ].join('\n')

  try {
    const response = await fetch(
      'https://generativelanguage.googleapis.com/v1beta/models/gemini-4-hydrogen:generateContent',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': apiKey,
        },
        body: JSON.stringify({
          contents: [{ role: 'user', parts: [{ text: prompt }] }],
          generationConfig: {
            responseMimeType: 'application/json',
            temperature: 0.2,
          },
        }),
      },
    )

    if (!response.ok) {
      return res.json(fallback)
    }

    const result = (await response.json()) as {
      candidates?: Array<{
        content?: { parts?: Array<{ text?: string }> }
      }>
    }

    const rawText = result.candidates?.[0]?.content?.parts?.[0]?.text
    if (!rawText) {
      return res.json(fallback)
    }

    const parsed = JSON.parse(rawText) as {
      rootCause?: string
      impact?: string
      patchedCode?: string
      verificationSteps?: string[]
    }

    return res.json({
      source: 'gemini-ai' as const,
      rootCause: parsed.rootCause || fallback.rootCause,
      impact: parsed.impact || fallback.impact,
      patchedCode: parsed.patchedCode || fallback.patchedCode,
      verificationSteps:
        Array.isArray(parsed.verificationSteps) && parsed.verificationSteps.length > 0
          ? parsed.verificationSteps
          : fallback.verificationSteps,
    })
  } catch {
    return res.json(fallback)
  }
})

function runSemgrep(
  executablePath: string,
  workingDirectory: string,
): Promise<string> {
  return new Promise((resolve, reject) => {
    execFile(
      executablePath,
      ['scan', '--config', 'p/security-audit', '--json', '--metrics=off', '.'],
      {
        cwd: workingDirectory,
        timeout: 120000,
        maxBuffer: 10 * 1024 * 1024,
        windowsHide: true,
      },
      (error, stdout, stderr) => {
        if (stdout && stdout.trim()) {
          resolve(stdout)
          return
        }

        reject(
          new Error(
            stderr?.trim() ||
              error?.message ||
              'Semgrep did not return scan results.',
          ),
        )
      },
    )
  })
}

async function getSourceExcerpt(
  repositoryDirectory: string,
  relativeFile: string,
  findingLine: number,
): Promise<SourceLine[]> {
  try {
    const root = path.resolve(repositoryDirectory)
    const filePath = path.resolve(root, relativeFile)
    const relative = path.relative(root, filePath)

    if (relative.startsWith('..') || path.isAbsolute(relative)) {
      return []
    }

    const stat = await fs.stat(filePath)
    if (!stat.isFile() || stat.size > 1024 * 1024) {
      return []
    }

    const content = await fs.readFile(filePath, 'utf8')
    const lines = content.split(/\r?\n/)
    const center = Math.max(1, findingLine)
    const start = Math.max(1, center - 4)
    const end = Math.min(lines.length, center + 4)

    return lines.slice(start - 1, end).map((text, index) => ({
      line: start + index,
      text: text.slice(0, 1000),
    }))
  } catch {
    return []
  }
}

async function resolveSemgrepExecutable(): Promise<string> {
  const localAppData = process.env.LOCALAPPDATA || ''
  const candidates = [
    process.env.SEMGREP_PATH,
    'semgrep',
    path.join(localAppData, 'Python', 'pythoncore-3.14', 'Scripts', 'semgrep.exe'),
    path.join(localAppData, 'Python', 'pythoncore-3.14-64', 'Scripts', 'semgrep.exe'),
  ].filter((candidate): candidate is string => Boolean(candidate))

  for (const candidate of candidates) {
    if (candidate === 'semgrep') {
      const foundOnPath = await new Promise<boolean>((resolve) => {
        execFile('which', ['semgrep'], { windowsHide: true }, (error) => {
          resolve(!error)
        })
      })
      if (foundOnPath) return 'semgrep'
      continue
    }

    try {
      await fs.access(candidate)
      return candidate
    } catch {
      // Try the next candidate.
    }
  }

  return ''
}

app.post('/api/scan', async (req, res) => {
  const repositoryUrl = req.body?.repositoryUrl

  if (typeof repositoryUrl !== 'string' || !repositoryUrl.trim()) {
    return res.status(400).json({
      error: 'Please provide a repository URL.',
    })
  }

  let parsedUrl: URL

  try {
    parsedUrl = new URL(repositoryUrl.trim())
  } catch {
    return res.status(400).json({
      error: 'Invalid repository URL.',
    })
  }

  const pathParts = parsedUrl.pathname.split('/').filter(Boolean)

  if (
    parsedUrl.protocol !== 'https:' ||
    parsedUrl.hostname !== 'github.com' ||
    parsedUrl.username ||
    parsedUrl.password ||
    parsedUrl.port ||
    pathParts.length !== 2 ||
    !/^[A-Za-z0-9_.-]+$/.test(pathParts[0]) ||
    !/^[A-Za-z0-9_.-]+$/.test(pathParts[1]) ||
    pathParts[0] === '.' ||
    pathParts[1] === '.' ||
    pathParts[1].endsWith('.git')
  ) {
    return res.status(400).json({
      error: 'Please enter a valid public GitHub repository URL.',
    })
  }

  const safeRepositoryUrl =
    `https://github.com/${pathParts[0]}/${pathParts[1]}`

  const tempDirectory = path.join(os.tmpdir(), `sentinel-${randomUUID()}`)
  const repositoryDirectory = path.join(tempDirectory, 'repository')
  const semgrepPath = await resolveSemgrepExecutable()

  try {
    await fs.mkdir(repositoryDirectory, { recursive: true })

    const git = simpleGit({
      baseDir: tempDirectory,
      timeout: { block: 120000 },
    })

    await git.clone(safeRepositoryUrl, repositoryDirectory, [
      '--depth=1',
      '--single-branch',
    ])

    if (!semgrepPath) {
      throw new Error(
        'Semgrep CLI was not found. Set SEMGREP_PATH or verify its installation.',
      )
    }

    const output = await runSemgrep(semgrepPath, repositoryDirectory)

    let scanResult: {
      results?: Array<{
        check_id: string
        path: string
        start: { line: number }
        extra: {
          message: string
          severity?: string
          metadata?: Record<string, unknown>
        }
      }>
      errors?: Array<{ message?: string }>
    }

    try {
      scanResult = JSON.parse(output)
    } catch {
      throw new Error('Semgrep returned invalid JSON output.')
    }

    const findings: Finding[] = await Promise.all(
      (scanResult.results || []).map(async (finding) => {
        const metadata = finding.extra.metadata || {}
        const severity = finding.extra.severity || 'INFO'
        const owaspCategory = classifyOwasp(metadata)
        const risk = calculateFindingRisk(severity, owaspCategory, metadata)

        return {
          ruleId: finding.check_id,
          file: finding.path,
          line: finding.start.line,
          message: finding.extra.message,
          severity,
          metadata,
          owaspCategory,
          risk,
          sourceCode: await getSourceExcerpt(
            repositoryDirectory,
            finding.path,
            finding.start.line,
          ),
        }
      }),
    )

    const scanId = randomUUID()
    const scannedAt = new Date().toISOString()
    const severityCounts = severityCountsFor(findings)
    const riskSummary = calculateRepositoryRisk(findings)
    const scannerErrors = scanResult.errors || []

    db.prepare(`
      INSERT INTO scans (
        id, repository_url, scanned_at, finding_count,
        severity_counts, scanner_errors, findings
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      scanId,
      safeRepositoryUrl,
      scannedAt,
      findings.length,
      JSON.stringify(severityCounts),
      JSON.stringify(scannerErrors),
      JSON.stringify(findings),
    )

    return res.json({
      status: 'success',
      scanId,
      scannedAt,
      repositoryUrl: safeRepositoryUrl,
      summary: {
        findings: findings.length,
        severityCounts,
        risk: riskSummary,
      },
      findings,
      scannerErrors,
      message: 'Repository scan completed and saved to history.',
    })
  } catch (error) {
    console.error('Repository scan failed:', error)

    return res.status(500).json({
      error:
        error instanceof Error
          ? error.message
          : 'The security scan could not be completed.',
    })
  } finally {
    await fs.rm(tempDirectory, {
      recursive: true,
      force: true,
    }).catch((error) => {
      console.error('Temporary-folder cleanup failed:', error)
    })
  }
})

// Serve compiled frontend in production so one service hosts both UI and API.
const distDirectory = path.resolve(currentDirectory, '../dist')
app.use(express.static(distDirectory))
app.get('/{*splat}', (req, res, next) => {
  if (req.path.startsWith('/api')) {
    return next()
  }
  return res.sendFile(path.join(distDirectory, 'index.html'))
})

const server = app.listen(PORT, () => {
  console.log(`SentinelAI backend running at http://localhost:${PORT}`)
  console.log(`Scan history database: ${databasePath}`)
})

function closeDatabase() {
  server.close(() => {
    db.close()
    process.exit(0)
  })
}

process.on('SIGINT', closeDatabase)
process.on('SIGTERM', closeDatabase)