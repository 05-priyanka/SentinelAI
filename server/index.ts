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
const PORT = 5000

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

type SourceLine = { line: number; text: string }
type Finding = {
  ruleId: string
  file: string
  line: number
  message: string
  severity: string
  metadata: Record<string, unknown>
  owaspCategory?: OwaspCategory
  sourceCode: SourceLine[]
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
app.use(express.json({ limit: '10kb' }))

app.get('/', (_req, res) => {
  res.json({
    message: 'Welcome to SentinelAI Security API!',
    status: 'running',
  })
})

app.get('/api/health', (_req, res) => {
  res.json({
    status: 'healthy',
    service: 'SentinelAI Backend',
    database: 'connected',
  })
})

// Return recent scans without the full findings payload to keep this response small.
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

// Return one saved scan, including its findings and source excerpts.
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

    return res.json({
      id: row.id,
      repositoryUrl: row.repositoryUrl,
      scannedAt: row.scannedAt,
      summary: {
        findings: row.findingCount,
        severityCounts: JSON.parse(row.severityCounts),
      },
      scannerErrors: JSON.parse(row.scannerErrors),
      findings: JSON.parse(row.findings),
    })
  } catch (error) {
    console.error('Could not retrieve saved scan:', error)
    return res.status(500).json({ error: 'Could not retrieve saved scan.' })
  }
})

// Delete one saved scan. This does not affect the GitHub repository.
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
        // Semgrep can return a non-zero exit code while still returning valid JSON.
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

// Read a small, bounded excerpt around the reported line.
// The resolved path must stay inside the temporary repository directory.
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
    // Binary, missing, unreadable, or otherwise unavailable source files
    // should not make the whole repository scan fail.
    return []
  }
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

  const localAppData = process.env.LOCALAPPDATA || ''
  const semgrepCandidates = [
    process.env.SEMGREP_PATH,
    path.join(localAppData, 'Python', 'pythoncore-3.14', 'Scripts', 'semgrep.exe'),
    path.join(localAppData, 'Python', 'pythoncore-3.14-64', 'Scripts', 'semgrep.exe'),
  ].filter((candidate): candidate is string => Boolean(candidate))

  let semgrepPath = ''
  for (const candidate of semgrepCandidates) {
    try {
      await fs.access(candidate)
      semgrepPath = candidate
      break
    } catch {
      // Try the next known installation location.
    }
  }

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
      (scanResult.results || []).map(async (finding) => ({
        ruleId: finding.check_id,
        file: finding.path,
        line: finding.start.line,
        message: finding.extra.message,
        severity: finding.extra.severity || 'INFO',
        metadata: finding.extra.metadata || {},
        owaspCategory: classifyOwasp(finding.extra.metadata || {}),
        sourceCode: await getSourceExcerpt(
          repositoryDirectory,
          finding.path,
          finding.start.line,
        ),
      })),
    )

    const scanId = randomUUID()
    const scannedAt = new Date().toISOString()
    const severityCounts = severityCountsFor(findings)
    const scannerErrors = scanResult.errors || []

    // Save the full result so a previous scan can be opened without rerunning it.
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
