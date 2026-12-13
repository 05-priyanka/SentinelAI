import { useCallback, useEffect, useState } from 'react'
import './App.css'

type Severity = 'Critical' | 'High' | 'Medium' | 'Low' | 'Info'

type OwaspCategory = {
  id: string
  name: string
  version: string
} | null

type RiskBand = 'Critical' | 'High' | 'Medium' | 'Low' | 'None'

type FindingRisk = {
  score: number
  band: Exclude<RiskBand, 'None'>
  basis?: string
}

type RepositoryRiskSummary = {
  score: number
  band: RiskBand
  basis?: string
  disclaimer?: string
}

type Finding = {
  ruleId: string
  file: string
  line: number
  message: string
  severity: Severity
  metadata?: Record<string, unknown>
  owaspCategory?: OwaspCategory
  risk?: FindingRisk
  sourceCode?: Array<{ line: number; text: string }>
}

type ApiFinding = {
  ruleId: string
  file: string
  line: number
  message: string
  severity?: string
  metadata?: Record<string, unknown>
  owaspCategory?: OwaspCategory
  risk?: FindingRisk
  sourceCode?: Array<{ line: number; text: string }>
}

type ApiResponse = {
  id?: string
  scanId?: string
  scannedAt?: string
  status?: string
  message?: string
  error?: string
  repositoryUrl?: string
  summary?: {
    findings?: number
    severityCounts?: Record<string, number>
    risk?: RepositoryRiskSummary
  }
  findings?: ApiFinding[]
  scannerErrors?: Array<{ message?: string }>
}

type ScanHistoryItem = {
  id: string
  repositoryUrl: string
  scannedAt: string
  findingCount: number
  severityCounts: Record<string, number>
}

type AiExplanation = {
  source: 'gemini-ai' | 'heuristic-fallback'
  rootCause: string
  impact: string
  patchedCode: string
  verificationSteps: string[]
}

type ScanComparison = {
  baselineScanId: string
  baselineScannedAt: string
  baselineRiskScore: number
  baselineRiskBand: RiskBand
  riskDelta: number
  newFindings: Finding[]
  fixedFindings: Finding[]
  unchangedCount: number
}

const OWASP_TOP_10_ORDER = [
  'A01:2021',
  'A02:2021',
  'A03:2021',
  'A04:2021',
  'A05:2021',
  'A06:2021',
  'A07:2021',
  'A08:2021',
  'A09:2021',
  'A10:2021',
] as const

const OWASP_TOP_10_NAMES: Record<string, string> = {
  'A01:2021': 'Broken Access Control',
  'A02:2021': 'Cryptographic Failures',
  'A03:2021': 'Injection',
  'A04:2021': 'Insecure Design',
  'A05:2021': 'Security Misconfiguration',
  'A06:2021': 'Vulnerable and Outdated Components',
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

function scoreToBand(score: number): Exclude<RiskBand, 'None'> {
  if (score >= 80) return 'Critical'
  if (score >= 55) return 'High'
  if (score >= 30) return 'Medium'
  return 'Low'
}

function getFindingRisk(finding: Finding): FindingRisk {
  if (finding.risk && typeof finding.risk.score === 'number') {
    return {
      score: finding.risk.score,
      band: finding.risk.band || scoreToBand(finding.risk.score),
      basis: finding.risk.basis || 'automated-triage',
    }
  }

  const base =
    finding.severity === 'Critical'
      ? 85
      : finding.severity === 'High'
        ? 70
        : finding.severity === 'Medium'
          ? 45
          : finding.severity === 'Low'
            ? 25
            : 12
  const owaspId = finding.owaspCategory?.id
  const owaspBonus = owaspId ? (OWASP_RISK_BONUS[owaspId] ?? 6) : 0
  const hasCwe = Boolean(finding.metadata?.cwe)
  const cweBonus = hasCwe && !owaspId ? 4 : hasCwe ? 2 : 0
  const score = Math.min(100, Math.max(5, base + owaspBonus + cweBonus))

  return {
    score,
    band: scoreToBand(score),
    basis: 'automated-triage',
  }
}

function getRepositoryRisk(
  findings: Finding[],
  summaryRisk?: RepositoryRiskSummary,
): RepositoryRiskSummary {
  if (summaryRisk && typeof summaryRisk.score === 'number') {
    return summaryRisk
  }

  if (findings.length === 0) {
    return {
      score: 0,
      band: 'None',
      basis: 'automated-triage',
    }
  }

  const ranked = findings
    .map((finding) => getFindingRisk(finding).score)
    .sort((a, b) => b - a)
  const weights = [1.0, 0.65, 0.4, 0.25, 0.15]
  let weightedSum = 0
  let totalWeight = 0

  ranked.forEach((score, index) => {
    const weight = weights[index] ?? 0.1
    weightedSum += score * weight
    totalWeight += weight
  })

  const score = Math.min(100, Math.round(weightedSum / totalWeight))
  return {
    score,
    band: scoreToBand(score),
    basis: 'automated-triage',
  }
}

function getRiskColor(band: RiskBand): string {
  switch (band) {
    case 'Critical':
      return '#f43f5e'
    case 'High':
      return '#fb7185'
    case 'Medium':
      return '#fbbf24'
    case 'Low':
      return '#38bdf8'
    default:
      return '#a5b4fc'
  }
}

function getOwaspBadgeLabel(owasp?: OwaspCategory): string {
  if (!owasp || !owasp.id) return 'Unmapped OWASP'
  return owasp.name ? `${owasp.id} · ${owasp.name}` : owasp.id
}

function getOwaspFilterKey(owasp?: OwaspCategory): string {
  if (!owasp || !owasp.id) return 'UNMAPPED'
  return owasp.id
}

function normalizeSeverity(severity?: string): Severity {
  switch (severity?.toUpperCase()) {
    case 'CRITICAL':
      return 'Critical'
    case 'HIGH':
    case 'ERROR':
      return 'High'
    case 'MEDIUM':
    case 'WARNING':
      return 'Medium'
    case 'LOW':
      return 'Low'
    default:
      return 'Info'
  }
}

type RemediationPlan = {
  title: string
  whyItMatters: string
  steps: string[]
  exampleLabel: string
  example: string
  verification: string[]
}

function getRemediationPlan(finding: Finding): RemediationPlan {
  const rule = finding.ruleId.toLowerCase()
  const message = finding.message.toLowerCase()

  if (
    rule.includes('var-in-href') ||
    (message.includes('href') &&
      (message.includes('javascript:') || message.includes('template variable')))
  ) {
    return {
      title: 'Validate URL destinations before placing them in links',
      whyItMatters:
        'If an attacker can control this value, a dangerous URL scheme or unexpected destination may be used. The actual impact depends on where the value comes from and how the application renders it.',
      steps: [
        'Open the affected file and inspect the reported line and nearby code.',
        'Trace where the URL value originates and whether a user can influence it.',
        'Allow only the URL schemes and destinations the feature genuinely needs; reject javascript: and other unexpected schemes.',
        'Use the framework’s URL-generation and template-safety features. HTML escaping alone does not make every URL scheme safe.',
        'Add a test for a normal URL and a rejected unsafe URL before merging the change.',
      ],
      exampleLabel: 'Illustrative JavaScript URL-validation example (adapt to your framework)',
      example: `function isAllowedLink(value) {
  try {
    const url = new URL(value, window.location.origin)
    return (
      ['http:', 'https:'].includes(url.protocol) &&
      url.origin === window.location.origin
    )
  } catch {
    return false
  }
}`,
      verification: [
        'Confirm expected links still work.',
        'Confirm javascript: URLs and unexpected external destinations are rejected if they are not required.',
        'Run the scan again and review the changed line.',
      ],
    }
  }

  if (
    rule.includes('hardcoded') ||
    message.includes('hard-coded credential') ||
    message.includes('hardcoded secret')
  ) {
    return {
      title: 'Remove the secret from source code and rotate it',
      whyItMatters:
        'Credentials committed to a repository may be copied into forks, logs, caches, or Git history. Removing the line alone does not invalidate a secret that was already exposed.',
      steps: [
        'Identify the credential type and revoke or rotate it if it is real.',
        'Load the replacement from an environment variable or a managed secret store.',
        'Make sure the secret is not sent to browser code or included in logs.',
        'If needed, follow your organization’s process for cleaning repository history; coordinate before rewriting shared history.',
        'Add secret scanning to prevent similar commits in the future.',
      ],
      exampleLabel: 'Illustrative Node.js example',
      example: `const apiKey = process.env.SERVICE_API_KEY

if (!apiKey) {
  throw new Error('SERVICE_API_KEY is not configured')
}`,
      verification: [
        'Confirm the application works with the secret supplied through its deployment configuration.',
        'Search the current source for the old credential without printing it into logs.',
        'Run secret scanning again and confirm the exposed value is no longer present.',
      ],
    }
  }

  if (
    rule.includes('redirect') ||
    message.includes('open redirect') ||
    message.includes('redirect')
  ) {
    return {
      title: 'Restrict redirects to trusted destinations',
      whyItMatters:
        'An untrusted redirect target can send users to a misleading or malicious website. Risk depends on whether the destination is controllable and what protections already exist.',
      steps: [
        'Find the code that reads the redirect destination.',
        'Prefer a relative path inside the application when possible.',
        'If external redirects are required, validate against an explicit allowlist of trusted hosts.',
        'Reject malformed URLs and unexpected schemes rather than trying to repair them silently.',
        'Add tests for allowed destinations and rejected attacker-controlled destinations.',
      ],
      exampleLabel: 'Illustrative allowlist pattern (adapt to the server framework)',
      example: `const allowedHosts = new Set(['app.example.com'])

function isAllowedRedirect(urlString) {
  try {
    const url = new URL(urlString, 'https://app.example.com')
    return url.protocol === 'https:' && allowedHosts.has(url.host)
  } catch {
    return false
  }
}`,
      verification: [
        'Test a normal in-app redirect.',
        'Test an untrusted host, a malformed URL, and an unexpected scheme.',
        'Confirm the application rejects destinations outside the intended policy.',
      ],
    }
  }

  if (rule.includes('sql') || message.includes('sql injection')) {
    return {
      title: 'Use parameterized database queries',
      whyItMatters:
        'Building a query by concatenating untrusted input can let input change the meaning of the query. Confirm how the value reaches the database before deciding the final fix.',
      steps: [
        'Trace the value from the request to the database call.',
        'Replace string concatenation with parameterized queries or the framework ORM’s safe query API.',
        'Avoid building SQL fragments from untrusted input; use allowlists for identifiers that cannot be parameterized.',
        'Add tests for normal input and input containing SQL metacharacters.',
      ],
      exampleLabel: 'Illustrative parameterized-query pattern',
      example: `// Example shape only; use your database driver's API.
db.query(
  'SELECT * FROM users WHERE email = ?',
  [email]
)`,
      verification: [
        'Confirm ordinary lookups still work.',
        'Test input containing quotes and SQL metacharacters.',
        'Run the scan again and review the database call.',
      ],
    }
  }

  if (rule.includes('eval') || message.includes('eval(')) {
    return {
      title: 'Avoid evaluating strings as executable code',
      whyItMatters:
        'If untrusted input reaches a dynamic code-evaluation function, data may be executed as code. The actual risk depends on the source and flow of the value.',
      steps: [
        'Trace the input that reaches the dynamic evaluation call.',
        'Replace evaluation with ordinary data parsing or explicit control flow where possible.',
        'For JSON, use JSON.parse rather than eval.',
        'Add tests for malformed and attacker-controlled input.',
      ],
      exampleLabel: 'Illustrative replacement for parsing JSON',
      example: `// Avoid: eval(untrustedText)
const data = JSON.parse(untrustedText)`,
      verification: [
        'Confirm valid inputs still produce the expected result.',
        'Confirm malformed input is handled safely.',
        'Run the scan again and inspect the changed code.',
      ],
    }
  }

  return {
    title: 'Review the flagged code path and apply a targeted fix',
    whyItMatters:
      'Semgrep identified a code pattern that matches a security rule. This is a signal to investigate, not by itself proof that the application is exploitable.',
    steps: [
      'Open the affected file and inspect the reported line plus surrounding code.',
      'Trace where relevant values originate and where they are used.',
      'Open the Semgrep rule references below, if provided, and compare them with the actual framework and code.',
      'Apply the smallest framework-appropriate change that addresses the root cause.',
      'Add a regression test for the vulnerable behavior.',
    ],
    exampleLabel: 'No generic code patch supplied',
    example:
      'A safe patch depends on the actual code around this finding. Avoid copying a generic snippet without checking its fit.',
    verification: [
      'Run relevant unit or integration tests.',
      'Run the security scan again and compare the original finding.',
      'Review the code change to ensure it does not introduce a regression.',
    ],
  }
}

function App() {
  const [repository, setRepository] = useState('')
  const [scanMessage, setScanMessage] = useState('')
  const [scanError, setScanError] = useState('')
  const [isLoading, setIsLoading] = useState(false)

  const [activeScanId, setActiveScanId] = useState<string | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [repositoryRisk, setRepositoryRisk] = useState<RepositoryRiskSummary>({
    score: 0,
    band: 'None',
    basis: 'automated-triage',
  })
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null)
  const [aiExplanation, setAiExplanation] = useState<AiExplanation | null>(null)
  const [aiLoading, setAiLoading] = useState(false)
  const [aiError, setAiError] = useState('')

  const [scanComparison, setScanComparison] = useState<ScanComparison | null>(null)
  const [compareLoading, setCompareLoading] = useState(false)
  const [compareError, setCompareError] = useState('')
  const [showDiffDetails, setShowDiffDetails] = useState(true)

  const [searchTerm, setSearchTerm] = useState('')
  const [severityFilter, setSeverityFilter] = useState<'All' | Severity>('All')
  const [owaspFilter, setOwaspFilter] = useState<string>('All')
  const [sortOrder, setSortOrder] = useState<
    'risk-desc' | 'severity-desc' | 'severity-asc' | 'file-asc' | 'file-desc' | 'line-asc'
  >('risk-desc')
  const [scannedRepository, setScannedRepository] = useState('')
  const [hasScanned, setHasScanned] = useState(false)
  const [lastScan, setLastScan] = useState<string | null>(null)

  const [scanHistory, setScanHistory] = useState<ScanHistoryItem[]>([])
  const [historyLoading, setHistoryLoading] = useState(false)
  const [historyError, setHistoryError] = useState('')
  const [openingHistoryId, setOpeningHistoryId] = useState<string | null>(null)
  const [deletingHistoryId, setDeletingHistoryId] = useState<string | null>(null)

  function selectFinding(finding: Finding | null) {
    setSelectedFinding(finding)
    setAiExplanation(null)
    setAiError('')
    setAiLoading(false)
  }

  async function requestAiExplanation(finding: Finding) {
    setAiLoading(true)
    setAiError('')
    setAiExplanation(null)

    try {
      const response = await fetch('http://localhost:5000/api/explain', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          ruleId: finding.ruleId,
          file: finding.file,
          line: finding.line,
          message: finding.message,
          severity: finding.severity,
          owaspCategory: finding.owaspCategory ?? null,
          risk: getFindingRisk(finding),
          metadata: finding.metadata || {},
          sourceCode: finding.sourceCode || [],
        }),
      })

      const data = (await response.json()) as AiExplanation & { error?: string }
      if (!response.ok) {
        throw new Error(data.error || 'Could not generate explanation.')
      }

      setAiExplanation(data)
    } catch (error) {
      setAiError(
        error instanceof Error
          ? error.message
          : 'Could not generate AI explanation.',
      )
    } finally {
      setAiLoading(false)
    }
  }

  const loadScanHistory = useCallback(async () => {
    setHistoryLoading(true)
    setHistoryError('')

    try {
      const response = await fetch('http://localhost:5000/api/scans')
      const data = (await response.json()) as {
        scans?: ScanHistoryItem[]
        error?: string
      }

      if (!response.ok) {
        throw new Error(data.error || 'Could not load scan history.')
      }

      setScanHistory(Array.isArray(data.scans) ? data.scans : [])
    } catch (error) {
      setHistoryError(
        error instanceof Error
          ? error.message
          : 'Could not connect to the scan history API.',
      )
    } finally {
      setHistoryLoading(false)
    }
  }, [])

  useEffect(() => {
    void loadScanHistory()
  }, [loadScanHistory])

  async function openSavedScan(scanId: string) {
    setOpeningHistoryId(scanId)
    setHistoryError('')

    try {
      const response = await fetch(
        `http://localhost:5000/api/scans/${encodeURIComponent(scanId)}`,
      )
      const data = (await response.json()) as ApiResponse

      if (!response.ok) {
        throw new Error(data.error || 'Could not open this saved scan.')
      }

      if (!Array.isArray(data.findings)) {
        throw new Error('The saved scan did not contain valid findings.')
      }

      const restoredFindings: Finding[] = data.findings.map((finding) => {
        const normalized: Finding = {
          ruleId: finding.ruleId,
          file: finding.file,
          line: finding.line,
          message: finding.message,
          severity: normalizeSeverity(finding.severity),
          metadata: finding.metadata || {},
          owaspCategory: finding.owaspCategory ?? null,
          risk: finding.risk,
          sourceCode: Array.isArray(finding.sourceCode) ? finding.sourceCode : [],
        }
        return {
          ...normalized,
          risk: getFindingRisk(normalized),
        }
      })

      setActiveScanId(data.id || scanId)
      setFindings(restoredFindings)
      setRepositoryRisk(getRepositoryRisk(restoredFindings, data.summary?.risk))
      setScannedRepository(data.repositoryUrl || '')
      setRepository(data.repositoryUrl || '')
      setHasScanned(true)
      setLastScan(
        data.scannedAt ? new Date(data.scannedAt).toLocaleString() : 'Saved scan',
      )
      selectFinding(null)
      setScanComparison(null)
      setCompareError('')
      setShowDiffDetails(true)
      setSearchTerm('')
      setSeverityFilter('All')
      setOwaspFilter('All')
      setSortOrder('risk-desc')
      setScanMessage('Previous scan results loaded from history.')
      setScanError('')
      document.getElementById('findings')?.scrollIntoView({ behavior: 'smooth' })
    } catch (error) {
      setHistoryError(
        error instanceof Error ? error.message : 'Could not open this saved scan.',
      )
    } finally {
      setOpeningHistoryId(null)
    }
  }

  async function deleteSavedScan(scanId: string) {
    if (!window.confirm('Delete this scan from history? This cannot be undone.')) {
      return
    }

    setDeletingHistoryId(scanId)
    setHistoryError('')

    try {
      const response = await fetch(
        `http://localhost:5000/api/scans/${encodeURIComponent(scanId)}`,
        {
          method: 'DELETE',
        },
      )
      const data = (await response.json()) as { error?: string }

      if (!response.ok) {
        throw new Error(data.error || 'Could not delete this scan.')
      }

      setScanHistory((current) => current.filter((scan) => scan.id !== scanId))
      if (activeScanId === scanId) {
        setActiveScanId(null)
      }
      if (scanComparison?.baselineScanId === scanId) {
        setScanComparison(null)
      }
    } catch (error) {
      setHistoryError(
        error instanceof Error ? error.message : 'Could not delete this scan.',
      )
    } finally {
      setDeletingHistoryId(null)
    }
  }

  async function handleScan() {
    if (!repository.trim()) {
      setScanError('Please enter a GitHub repository URL first.')
      setScanMessage('')
      return
    }

    setIsLoading(true)
    setScanMessage('')
    setScanError('')
    setHasScanned(false)
    setActiveScanId(null)
    setFindings([])
    setRepositoryRisk({ score: 0, band: 'None', basis: 'automated-triage' })
    selectFinding(null)
    setScanComparison(null)
    setCompareError('')
    setShowDiffDetails(true)
    setOwaspFilter('All')
    setScannedRepository('')

    try {
      const response = await fetch('http://localhost:5000/api/scan', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        body: JSON.stringify({
          repositoryUrl: repository.trim(),
        }),
      })

      const data = (await response.json()) as ApiResponse

      if (!response.ok) {
        setScanError(data.error || 'The security scan failed.')
        return
      }

      if (data.status !== 'success' || !Array.isArray(data.findings)) {
        setScanError(
          'The backend did not return valid scan findings. Please check the backend response.',
        )
        return
      }

      const actualFindings: Finding[] = data.findings.map((finding) => {
        const normalized: Finding = {
          ruleId: finding.ruleId,
          file: finding.file,
          line: finding.line,
          message: finding.message,
          severity: normalizeSeverity(finding.severity),
          metadata: finding.metadata || {},
          owaspCategory: finding.owaspCategory ?? null,
          risk: finding.risk,
          sourceCode: Array.isArray(finding.sourceCode) ? finding.sourceCode : [],
        }
        return {
          ...normalized,
          risk: getFindingRisk(normalized),
        }
      })

      setActiveScanId(data.scanId || data.id || null)
      setFindings(actualFindings)
      setRepositoryRisk(getRepositoryRisk(actualFindings, data.summary?.risk))
      setScannedRepository(data.repositoryUrl || repository.trim())
      setHasScanned(true)
      setLastScan(
        data.scannedAt
          ? new Date(data.scannedAt).toLocaleString()
          : new Date().toLocaleString(),
      )
      await loadScanHistory()
      setScanMessage(data.message || 'The security scan completed successfully.')
    } catch {
      setScanError(
        'Could not connect to the backend. Make sure it is running at http://localhost:5000 and that Semgrep can scan the repository.',
      )
    } finally {
      setIsLoading(false)
    }
  }

  const previousScansForRepo = scanHistory.filter(
    (item) =>
      item.repositoryUrl.toLowerCase() === scannedRepository.toLowerCase() &&
      item.id !== activeScanId,
  )

  async function compareWithPreviousScan() {
    const baseline = previousScansForRepo[0]
    if (!baseline) return

    setCompareLoading(true)
    setCompareError('')

    try {
      const response = await fetch(
        `http://localhost:5000/api/scans/${encodeURIComponent(baseline.id)}`,
      )
      const data = (await response.json()) as ApiResponse

      if (!response.ok || !Array.isArray(data.findings)) {
        throw new Error(
          data.error || 'Could not load previous scan for comparison.',
        )
      }

      const baselineFindings: Finding[] = data.findings.map((finding) => {
        const normalized: Finding = {
          ruleId: finding.ruleId,
          file: finding.file,
          line: finding.line,
          message: finding.message,
          severity: normalizeSeverity(finding.severity),
          metadata: finding.metadata || {},
          owaspCategory: finding.owaspCategory ?? null,
          risk: finding.risk,
          sourceCode: Array.isArray(finding.sourceCode) ? finding.sourceCode : [],
        }
        return { ...normalized, risk: getFindingRisk(normalized) }
      })

      const baselineRisk = getRepositoryRisk(baselineFindings, data.summary?.risk)
      const fingerprint = (f: Finding) => `${f.ruleId}::${f.file}::${f.line}`

      const baselineMap = new Map(baselineFindings.map((f) => [fingerprint(f), f]))
      const currentMap = new Map(findings.map((f) => [fingerprint(f), f]))

      const newFindings = findings.filter((f) => !baselineMap.has(fingerprint(f)))
      const fixedFindings = baselineFindings.filter(
        (f) => !currentMap.has(fingerprint(f)),
      )
      const unchangedCount = findings.filter((f) =>
        baselineMap.has(fingerprint(f)),
      ).length

      setShowDiffDetails(true)
      setScanComparison({
        baselineScanId: baseline.id,
        baselineScannedAt: data.scannedAt || baseline.scannedAt,
        baselineRiskScore: baselineRisk.score,
        baselineRiskBand: baselineRisk.band,
        riskDelta: repositoryRisk.score - baselineRisk.score,
        newFindings,
        fixedFindings,
        unchangedCount,
      })
    } catch (error) {
      setCompareError(
        error instanceof Error ? error.message : 'Scan comparison failed.',
      )
    } finally {
      setCompareLoading(false)
    }
  }

  const criticalCount = findings.filter(
    (finding) => finding.severity === 'Critical',
  ).length

  const owaspSummary = OWASP_TOP_10_ORDER.map((id) => {
    const matching = findings.filter((finding) => finding.owaspCategory?.id === id)
    return {
      key: id,
      id,
      name: OWASP_TOP_10_NAMES[id],
      label: `${id} · ${OWASP_TOP_10_NAMES[id]}`,
      count: matching.length,
    }
  }).filter((item) => item.count > 0)

  const unmappedOwaspCount = findings.filter(
    (finding) => !finding.owaspCategory?.id,
  ).length

  const severityRank: Record<Severity, number> = {
    Critical: 5,
    High: 4,
    Medium: 3,
    Low: 2,
    Info: 1,
  }

  const filteredFindings = findings
    .filter((finding) => {
      const query = searchTerm.trim().toLowerCase()
      const metadata = finding.metadata || {}
      const owaspText = finding.owaspCategory
        ? `${finding.owaspCategory.id} ${finding.owaspCategory.name}`
        : 'unmapped owasp'
      const searchableMetadata = [
        owaspText,
        metadata.cwe,
        metadata.category,
        metadata.technology,
      ]
        .flatMap((value) => (Array.isArray(value) ? value : [value]))
        .filter((value) => typeof value === 'string' || typeof value === 'number')
        .join(' ')
        .toLowerCase()

      const matchesSearch =
        query === '' ||
        finding.ruleId.toLowerCase().includes(query) ||
        finding.message.toLowerCase().includes(query) ||
        finding.file.toLowerCase().includes(query) ||
        searchableMetadata.includes(query)

      const matchesSeverity =
        severityFilter === 'All' || finding.severity === severityFilter

      const matchesOwasp =
        owaspFilter === 'All' ||
        getOwaspFilterKey(finding.owaspCategory) === owaspFilter

      return matchesSearch && matchesSeverity && matchesOwasp
    })
    .sort((a, b) => {
      switch (sortOrder) {
        case 'severity-asc':
          return (
            severityRank[a.severity] - severityRank[b.severity] ||
            a.file.localeCompare(b.file)
          )
        case 'file-asc':
          return a.file.localeCompare(b.file) || a.line - b.line
        case 'file-desc':
          return b.file.localeCompare(a.file) || a.line - b.line
        case 'line-asc':
          return a.file.localeCompare(b.file) || a.line - b.line
        case 'severity-desc':
          return (
            severityRank[b.severity] - severityRank[a.severity] ||
            getFindingRisk(b).score - getFindingRisk(a).score ||
            a.file.localeCompare(b.file)
          )
        case 'risk-desc':
        default:
          return (
            getFindingRisk(b).score - getFindingRisk(a).score ||
            severityRank[b.severity] - severityRank[a.severity] ||
            a.file.localeCompare(b.file)
          )
      }
    })

  const getRemediationGuidance = (finding: Finding) => {
    const metadata = finding.metadata || {}
    const metadataFix = metadata.fix
    const metadataReferences = metadata.references
    const references = Array.isArray(metadataReferences)
      ? metadataReferences.filter(
          (reference): reference is string => typeof reference === 'string',
        )
      : []

    return {
      fix: typeof metadataFix === 'string' ? metadataFix : null,
      references,
      cwe: metadata.cwe,
      category: metadata.category,
      technology: metadata.technology,
    }
  }

  function escapeReportText(value: unknown): string {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;')
  }

  function csvCell(value: unknown): string {
    let text = String(value ?? '')
    if (/^[\s]*[=+\-@]/.test(text)) text = `'${text}`
    return `"${text.replace(/"/g, '""')}"`
  }

  function exportFindingsCsv() {
    if (!hasScanned) return

    const rows = [
      ['Repository', scannedRepository],
      ['Scan time', lastScan || ''],
      ['Overall Risk Score', `${repositoryRisk.score}/100 (${repositoryRisk.band})`],
      [],
      [
        'Severity',
        'Risk Score',
        'Risk Band',
        'Rule ID',
        'OWASP Top 10 Category',
        'OWASP Top 10 Name',
        'File',
        'Line',
        'Message',
        'CWE',
        'Category',
        'Technology',
        'Suggested fix',
      ],
      ...findings.map((finding) => {
        const guidance = getRemediationGuidance(finding)
        const risk = getFindingRisk(finding)
        return [
          finding.severity,
          risk.score,
          risk.band,
          finding.ruleId,
          finding.owaspCategory?.id ?? 'Unmapped',
          finding.owaspCategory?.name ?? '',
          finding.file,
          finding.line,
          finding.message,
          Array.isArray(guidance.cwe) ? guidance.cwe.join('; ') : guidance.cwe ?? '',
          Array.isArray(guidance.category)
            ? guidance.category.join('; ')
            : guidance.category ?? '',
          Array.isArray(guidance.technology)
            ? guidance.technology.join('; ')
            : guidance.technology ?? '',
          guidance.fix ?? '',
        ]
      }),
    ]

    const csv = rows.map((row) => row.map(csvCell).join(',')).join('\r\n')
    const blob = new Blob(['\uFEFF', csv], { type: 'text/csv;charset=utf-8;' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `sentinelai-findings-${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
  }

  function exportFindingsPdf() {
    if (!hasScanned) return

    const severityCounts = (
      ['Critical', 'High', 'Medium', 'Low', 'Info'] as Severity[]
    ).map((severity) => ({
      severity,
      count: findings.filter((finding) => finding.severity === severity).length,
    }))

    const owaspReportRows = [
      ...OWASP_TOP_10_ORDER.map((id) => ({
        category: `${id} — ${OWASP_TOP_10_NAMES[id]}`,
        count: findings.filter((finding) => finding.owaspCategory?.id === id).length,
      })).filter((item) => item.count > 0),
      ...(unmappedOwaspCount > 0
        ? [{ category: 'Unmapped OWASP Top 10:2021', count: unmappedOwaspCount }]
        : []),
    ]

    const findingSections = findings.length
      ? findings
          .map((finding, index) => {
            const plan = getRemediationPlan(finding)
            const guidance = getRemediationGuidance(finding)
            const risk = getFindingRisk(finding)

            const sourceLines = finding.sourceCode?.length
              ? finding.sourceCode
                  .map(
                    (sourceLine) => `
                <div class="source-line ${sourceLine.line === finding.line ? 'highlight' : ''}">
                  <span class="line-number">${sourceLine.line}</span>
                  <code>${escapeReportText(sourceLine.text || ' ')}</code>
                  ${sourceLine.line === finding.line ? '<span class="line-note">FLAGGED LINE</span>' : ''}
                </div>
              `,
                  )
                  .join('')
              : '<p class="muted">Source excerpt was not provided by the scanner for this finding.</p>'

            const metadataRows: Array<[string, unknown]> = [
              ['Risk Triage Score', `${risk.score}/100 (${risk.band})`],
              ['OWASP Top 10:2021', getOwaspBadgeLabel(finding.owaspCategory)],
              ['CWE', guidance.cwe],
              ['Category', guidance.category],
              ['Technology', guidance.technology],
            ]
            const metadataHtml = metadataRows
              .filter(([, value]) => value !== undefined && value !== null)
              .map(
                ([label, value]) => `
              <div class="meta-item">
                <span class="meta-label">${escapeReportText(label)}</span>
                <strong>${escapeReportText(Array.isArray(value) ? value.join(', ') : String(value))}</strong>
              </div>
            `,
              )
              .join('')

            const referencesHtml = guidance.references.length
              ? `<h3>Security references</h3><ul class="reference-list">${guidance.references
                  .map(
                    (reference) =>
                      `<li><a href="${escapeReportText(reference)}">${escapeReportText(reference)}</a></li>`,
                  )
                  .join('')}</ul>`
              : ''

            return `
            <section class="finding-detail ${index > 0 ? 'new-page' : ''}">
              <div class="detail-topline">
                <span class="section-kicker">FINDING ${String(index + 1).padStart(2, '0')} / ${String(findings.length).padStart(2, '0')}</span>
                <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
                  <span class="severity" style="background:#f5f3ff;border-color:#ddd6fe;color:#4c1d95">Risk ${risk.score}/100 (${escapeReportText(risk.band)})</span>
                  <span class="severity" style="background:#eef2ff;border-color:#c7d2fe;color:#3730a3">${escapeReportText(getOwaspBadgeLabel(finding.owaspCategory))}</span>
                  <span class="severity severity-${finding.severity.toLowerCase()}">${escapeReportText(finding.severity)} severity</span>
                </div>
              </div>
              <h2>${escapeReportText(finding.ruleId)}</h2>
              <p class="finding-description">${escapeReportText(finding.message)}</p>

              <div class="location-card">
                <span class="meta-label">AFFECTED LOCATION</span>
                <code>${escapeReportText(finding.file)}:${finding.line}</code>
              </div>

              ${metadataHtml ? `<div class="metadata-grid">${metadataHtml}</div>` : ''}

              <div class="report-section">
                <h3><span class="section-number">01</span> Affected source code</h3>
                <p class="section-intro">The line reported by Semgrep is highlighted below.</p>
                <div class="source-block">${sourceLines}</div>
              </div>

              <div class="report-section">
                <h3><span class="section-number">02</span> Why it matters</h3>
                <div class="explanation-card">${escapeReportText(plan.whyItMatters)}</div>
              </div>

              <div class="report-section">
                <h3><span class="section-number">03</span> Recommended remediation</h3>
                <h4>${escapeReportText(plan.title)}</h4>
                <ol class="steps-list">${plan.steps.map((step) => `<li>${escapeReportText(step)}</li>`).join('')}</ol>
                ${guidance.fix ? `<div class="suggested-fix"><strong>Semgrep suggested fix</strong><pre><code>${escapeReportText(guidance.fix)}</code></pre></div>` : ''}
              </div>

              <div class="report-section">
                <h3><span class="section-number">04</span> Illustrative code example</h3>
                <p class="section-intro">${escapeReportText(plan.exampleLabel)}</p>
                <pre class="example-code"><code>${escapeReportText(plan.example)}</code></pre>
                <p class="caution">Example only. Review the repository's actual code and adapt this pattern to its language, framework, and intended behavior before applying it.</p>
              </div>

              <div class="report-section">
                <h3><span class="section-number">05</span> Verification checklist</h3>
                <ul class="checklist">${plan.verification.map((step) => `<li>${escapeReportText(step)}</li>`).join('')}</ul>
              </div>
              ${referencesHtml}
            </section>
          `
          })
          .join('')
      : '<div class="empty-state"><h2>No findings reported</h2><p>Semgrep returned no findings for this scan. This does not guarantee that the repository is free of security vulnerabilities.</p></div>'

    const reportWindow = window.open('', '_blank')
    if (!reportWindow) {
      setScanError(
        'The report window was blocked. Allow pop-ups for this page, then try Download PDF report again.',
      )
      return
    }

    reportWindow.document.open()
    reportWindow.document.write(`<!doctype html>
      <html lang="en">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>SentinelAI | Security Assessment Report</title>
        <style>
          :root {
            color-scheme: light;
            --ink: #172033;
            --muted: #64748b;
            --line: #dce3ed;
            --panel: #f5f7fb;
            --navy: #111c35;
            --purple: #5b4bdb;
          }
          * { box-sizing: border-box; }
          html { background: #e9edf4; }
          body {
            margin: 0 auto; max-width: 980px; padding: 36px;
            background: #fff; color: var(--ink);
            font: 13px/1.58 Inter, "Segoe UI", Arial, sans-serif;
          }
          .report-brand {
            display: flex; justify-content: space-between; align-items: center;
            gap: 20px; border-bottom: 2px solid var(--navy); padding-bottom: 18px;
          }
          .brand-lockup { display: flex; align-items: center; gap: 12px; }
          .brand-mark {
            width: 42px; height: 42px; border-radius: 12px; background: var(--navy);
            color: #fff; display: grid; place-items: center; font-size: 23px; font-weight: 800;
          }
          .brand-name { font-size: 18px; font-weight: 800; letter-spacing: -.4px; }
          .brand-subtitle { color: var(--muted); font-size: 9px; letter-spacing: 1.7px; font-weight: 700; }
          .confidential { color: var(--muted); font-size: 9px; letter-spacing: 1.3px; text-align: right; }
          .cover-title { padding: 34px 0 24px; }
          .eyebrow { color: var(--purple); font-size: 10px; font-weight: 800; letter-spacing: 1.8px; }
          h1 { font-size: 31px; line-height: 1.15; letter-spacing: -1px; margin: 9px 0 12px; }
          h2 { font-size: 22px; line-height: 1.25; overflow-wrap: anywhere; margin: 10px 0 12px; }
          h3 { font-size: 15px; margin: 0 0 10px; display: flex; align-items: center; gap: 10px; }
          h4 { font-size: 13px; margin: 10px 0; }
          p, li { overflow-wrap: anywhere; }
          .muted { color: var(--muted); }
          .repo-box {
            border: 1px solid var(--line); border-radius: 10px; background: var(--panel);
            padding: 12px 15px; margin-top: 17px; overflow-wrap: anywhere;
          }
          .repo-label, .meta-label { display: block; color: var(--muted); font-size: 9px; font-weight: 800; letter-spacing: 1.1px; margin-bottom: 4px; }
          .summary-grid { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; margin: 22px 0; }
          .summary-card { border: 1px solid var(--line); border-radius: 10px; padding: 14px; background: #fff; }
          .summary-card .card-label { color: var(--muted); font-size: 10px; font-weight: 700; }
          .summary-card strong { display: block; font-size: 27px; line-height: 1.2; margin-top: 7px; }
          .summary-card.total { background: var(--navy); color: #fff; border-color: var(--navy); }
          .summary-card.total .card-label { color: #cbd5e1; }
          .severity-table { border-collapse: collapse; width: 100%; margin-top: 14px; }
          .severity-table th, .severity-table td { border-bottom: 1px solid var(--line); padding: 9px 10px; text-align: left; }
          .severity-table th { color: var(--muted); font-size: 9px; text-transform: uppercase; letter-spacing: 1px; background: var(--panel); }
          .severity-table td:last-child, .severity-table th:last-child { text-align: right; }
          .cover-note { border-left: 3px solid var(--purple); background: #f5f3ff; padding: 12px 14px; margin-top: 22px; font-size: 11px; }
          .report-footer { border-top: 1px solid var(--line); margin-top: 28px; padding-top: 10px; color: var(--muted); font-size: 9px; display: flex; justify-content: space-between; gap: 12px; }
          .finding-detail { padding-top: 8px; }
          .detail-topline { display: flex; justify-content: space-between; align-items: center; gap: 12px; border-bottom: 1px solid var(--line); padding-bottom: 12px; }
          .section-kicker { color: var(--muted); font-size: 10px; font-weight: 800; letter-spacing: 1.3px; }
          .severity { display: inline-block; border-radius: 999px; border: 1px solid #cbd5e1; padding: 4px 10px; font-size: 10px; font-weight: 800; white-space: nowrap; }
          .severity-critical, .severity-high { color: #b91c1c; border-color: #fecaca; background: #fef2f2; }
          .severity-medium { color: #92400e; border-color: #fde68a; background: #fffbeb; }
          .severity-low { color: #075985; border-color: #bae6fd; background: #f0f9ff; }
          .severity-info { color: #475569; border-color: #cbd5e1; background: #f8fafc; }
          .finding-description { font-size: 13px; color: #334155; }
          .location-card { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: 11px 13px; margin: 18px 0 12px; }
          .location-card code { font-size: 11px; overflow-wrap: anywhere; }
          .metadata-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; margin: 12px 0 22px; }
          .meta-item { border: 1px solid var(--line); border-radius: 8px; padding: 10px; min-width: 0; }
          .meta-item strong { font-size: 11px; overflow-wrap: anywhere; }
          .report-section { margin-top: 24px; }
          .section-number { display: inline-grid; place-items: center; width: 26px; height: 26px; border-radius: 7px; background: #eeecff; color: var(--purple); font-size: 10px; }
          .section-intro { margin: -2px 0 10px; color: var(--muted); font-size: 11px; }
          .source-block, .example-code {
            border: 1px solid #dbe2ed; border-radius: 9px; background: #101827; color: #e5edf8;
            padding: 12px; margin: 10px 0; overflow-wrap: anywhere;
          }
          .source-line { display: flex; flex-wrap: wrap; align-items: flex-start; gap: 9px; padding: 5px 7px; border-left: 3px solid transparent; }
          .source-line code { color: inherit; white-space: pre-wrap; overflow-wrap: anywhere; flex: 1 1 65%; min-width: 0; }
          .source-line.highlight { background: #4a202b; border-left-color: #fb7185; }
          .line-number { color: #a5b4fc; min-width: 25px; font: 10px/1.7 Consolas, monospace; }
          .line-note { color: #fda4af; font-size: 8px; font-weight: 800; letter-spacing: .5px; }
          pre { white-space: pre-wrap; overflow-wrap: anywhere; word-break: break-word; margin: 0; }
          code { font-family: Consolas, "Courier New", monospace; font-size: 10px; }
          .explanation-card { background: var(--panel); border: 1px solid var(--line); border-radius: 9px; padding: 13px 15px; }
          .steps-list, .checklist { padding-left: 23px; margin: 8px 0; }
          .steps-list li, .checklist li { margin: 6px 0; padding-left: 3px; }
          .checklist { list-style: none; padding-left: 0; }
          .checklist li { position: relative; padding-left: 24px; }
          .checklist li:before { content: "✓"; position: absolute; left: 0; top: 0; color: #047857; font-weight: 800; }
          .suggested-fix { border: 1px solid #bbf7d0; border-radius: 8px; background: #f0fdf4; padding: 12px; margin-top: 14px; }
          .suggested-fix pre { margin-top: 8px; }
          .caution { color: var(--muted); font-size: 10px; font-style: italic; }
          .reference-list { padding-left: 20px; }
          .reference-list li { margin: 6px 0; }
          a { color: #4338ca; overflow-wrap: anywhere; }
          .empty-state { border: 1px solid var(--line); border-radius: 12px; background: var(--panel); padding: 24px; margin-top: 20px; }
          @page { size: A4; margin: 16mm 15mm; }
          @media screen {
            body { margin: 24px auto; box-shadow: 0 8px 35px #cbd5e1; min-height: 100vh; }
          }
          @media print {
            html { background: #fff; }
            body { max-width: none; margin: 0; padding: 0; box-shadow: none; }
            .cover-page { break-after: page; page-break-after: always; }
            .new-page { break-before: page; page-break-before: always; }
            .report-section, .metadata-grid, .location-card, .detail-topline { break-inside: avoid; }
            a { color: #312e81; text-decoration: none; }
          }
        </style>
      </head>
      <body>
        <section class="cover-page">
          <header class="report-brand">
            <div class="brand-lockup">
              <div class="brand-mark">S</div>
              <div><div class="brand-name">SentinelAI</div><div class="brand-subtitle">APPLICATION SECURITY</div></div>
            </div>
            <div class="confidential">SECURITY ASSESSMENT<br>SCAN REPORT</div>
          </header>

          <div class="cover-title">
            <div class="eyebrow">AUTOMATED CODE SECURITY REVIEW</div>
            <h1>Security Assessment Report</h1>
            <p class="muted">A structured summary of potential security issues identified during static analysis.</p>
            <div class="repo-box"><span class="repo-label">SCANNED REPOSITORY</span><strong>${escapeReportText(scannedRepository)}</strong><br><span class="muted">Scan time: ${escapeReportText(lastScan || 'Not available')} · Triage Risk Score: <strong>${repositoryRisk.score}/100 (${escapeReportText(repositoryRisk.band)})</strong></span></div>
          </div>

          <div class="eyebrow">SCAN AT A GLANCE</div>
          <div class="summary-grid">
            <div class="summary-card total"><span class="card-label">Total findings</span><strong>${findings.length}</strong></div>
            ${severityCounts
              .filter((item) => item.severity !== 'Info')
              .map(
                (item) =>
                  `<div class="summary-card"><span class="card-label">${item.severity} severity</span><strong>${item.count}</strong></div>`,
              )
              .join('')}
          </div>

          <h2>Severity distribution</h2>
          <table class="severity-table">
            <thead><tr><th>Severity</th><th>Findings</th></tr></thead>
            <tbody>${severityCounts.map((item) => `<tr><td>${item.severity}</td><td>${item.count}</td></tr>`).join('')}</tbody>
          </table>

          ${
            owaspReportRows.length > 0
              ? `
            <h2>OWASP Top 10:2021 distribution</h2>
            <table class="severity-table">
              <thead><tr><th>OWASP Top 10:2021 Category</th><th>Findings</th></tr></thead>
              <tbody>${owaspReportRows.map((item) => `<tr><td>${escapeReportText(item.category)}</td><td>${item.count}</td></tr>`).join('')}</tbody>
            </table>
          `
              : ''
          }

          <div class="cover-note"><strong>How to read this report</strong><br>Semgrep matches code against security rules, and SentinelAI computes an automated risk triage score (0–100) from severity and OWASP/CWE context. Each result is a potential issue that should be reviewed in context; it is not automatically proof of an exploitable vulnerability.</div>
          <footer class="report-footer"><span>SentinelAI · Intelligent Application Security</span><span>Generated ${escapeReportText(lastScan || '')}</span></footer>
          <p class="muted no-print" style="font-size:10px;margin-top:18px">In the print dialog, select <strong>Save as PDF</strong>. For best results, enable background graphics if available.</p>
        </section>

        <header class="report-brand" style="margin-bottom:22px">
          <div class="brand-lockup"><div class="brand-mark">S</div><div><div class="brand-name">Detailed findings</div><div class="brand-subtitle">EVIDENCE · IMPACT · REMEDIATION</div></div></div>
          <div class="confidential">TOTAL FINDINGS<br>${findings.length}</div>
        </header>
        ${findingSections}
        <footer class="report-footer"><span>SentinelAI · Security Assessment</span><span>End of report</span></footer>
        <script>window.addEventListener('load', () => window.print())</script>
      </body>
      </html>`)
    reportWindow.document.close()
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">S</div>
          <div>
            <h2>SentinelAI</h2>
            <span>APPLICATION SECURITY</span>
          </div>
        </div>

        <div className="menu-label">WORKSPACE</div>

        <nav className="navigation">
          <a className="nav-item active" href="#dashboard">
            <span>▦</span> Dashboard
          </a>

          <a className="nav-item" href="#findings">
            <span>⌕</span> Security Findings
          </a>

          <a className="nav-item" href="#repository">
            <span>⌘</span> Repositories
          </a>

          <a className="nav-item" href="#history">
            <span>◷</span> Scan History
          </a>
        </nav>

        <div className="sidebar-bottom">
          <div className="status-dot"></div>
          <div>
            <strong>Security workspace</strong>
            <p>{hasScanned ? 'Scan completed' : 'Ready to scan'}</p>
          </div>
        </div>
      </aside>

      <main className="main-content" id="dashboard">
        <header className="topbar">
          <div>
            <span className="breadcrumb">Workspace /</span>
            <strong> Dashboard</strong>
          </div>

          <div className="profile">
            <div className="online-dot"></div>
            <span>Developer</span>
            <div className="avatar">D</div>
          </div>
        </header>

        <section className="page-heading">
          <div>
            <div className="eyebrow">YOUR SECURITY COMMAND CENTER</div>
            <h1>Security overview</h1>
            <p>
              Find vulnerabilities before they become problems. Keep your code
              secure with intelligent analysis.
            </p>
          </div>

          <div className="protected-badge">
            <span>✳</span> AI-assisted security
          </div>
        </section>

        <section className="hero-card" id="repository">
          <div className="hero-content">
            <div className="hero-tag">◈ &nbsp; REPOSITORY ANALYSIS</div>

            <h2>
              Secure your code.
              <br />
              Ship with confidence.
            </h2>

            <p>
              Enter a public GitHub repository URL to scan its code using the
              SentinelAI backend and Semgrep.
            </p>

            <form
              className="repository-form"
              onSubmit={(event) => {
                event.preventDefault()
                void handleScan()
              }}
            >
              <input
                type="url"
                placeholder="https://github.com/username/repository"
                value={repository}
                onChange={(event) => {
                  setRepository(event.target.value)
                  setScanMessage('')
                  setScanError('')
                }}
                aria-label="GitHub repository URL"
                required
                disabled={isLoading}
              />

              <button type="submit" disabled={isLoading}>
                {isLoading ? 'Scanning...' : 'Analyze repository ↗'}
              </button>
            </form>

            <div className="hero-note">
              <span>✓</span>
              Semgrep security scanning
              <span className="note-divider">·</span>
              {hasScanned ? 'Scan completed' : 'Ready to analyze'}
            </div>
          </div>

          <div className="shield-art" aria-hidden="true">
            <div className="shield-ring ring-one"></div>
            <div className="shield-ring ring-two"></div>

            <div className="shield">
              <span>✓</span>
            </div>

            <div className="floating-card card-top">
              <span className="mini-dot green"></span>
              Code protection
            </div>

            <div className="floating-card card-bottom">
              <span>✳</span>
              Intelligent analysis
            </div>
          </div>
        </section>

        {isLoading && (
          <div className="demo-notice" role="status">
            <strong>Scan in progress</strong>
            <p>
              Downloading the repository and running Semgrep. This may take a
              little time.
            </p>
          </div>
        )}

        {scanMessage && (
          <div className="demo-notice" role="status">
            <strong>Scan result:</strong> {scanMessage}
            {hasScanned && (
              <p>
                Repository: <code>{scannedRepository}</code>
              </p>
            )}
          </div>
        )}

        {scanError && (
          <div className="demo-notice error-notice" role="alert">
            <strong>Scan failed:</strong> {scanError}
          </div>
        )}

        <section className="stats-grid">
          <article className="stat-card">
            <div className="stat-top">
              <span>Total findings</span>
              <span className="stat-icon purple">⌕</span>
            </div>

            <div className="stat-number">
              {hasScanned ? findings.length : '—'}
            </div>
            <p>{hasScanned ? 'Actual scan findings' : 'Awaiting scan'}</p>
          </article>

          <article className="stat-card">
            <div className="stat-top">
              <span>Risk score</span>
              <span className="stat-icon red">!</span>
            </div>

            <div className="stat-number">
              {hasScanned ? `${repositoryRisk.score}/100` : '—'}
            </div>
            <p>
              {hasScanned
                ? `${repositoryRisk.band} triage risk · ${criticalCount} critical`
                : 'Awaiting scan'}
            </p>
          </article>

          <article className="stat-card">
            <div className="stat-top">
              <span>Repositories</span>
              <span className="stat-icon blue">⌘</span>
            </div>

            <div className="stat-number">{hasScanned ? '1' : '0'}</div>
            <p>
              {hasScanned ? 'Repository scanned this session' : 'None scanned'}
            </p>
          </article>

          <article className="stat-card">
            <div className="stat-top">
              <span>Last scan</span>
              <span className="stat-icon green">◷</span>
            </div>

            <div className="stat-number time-number">
              {hasScanned ? 'Complete' : 'Not yet'}
            </div>
            <p>{lastScan || 'No successful scan yet'}</p>
          </article>
        </section>

        <section
          aria-label="Visual security analytics"
          style={{
            display: 'grid',
            gridTemplateColumns: 'minmax(0, 1.25fr) minmax(260px, 0.75fr)',
            gap: '18px',
            margin: '22px 0 28px',
          }}
        >
          <article
            style={{
              border: '1px solid rgba(148, 163, 184, 0.22)',
              borderRadius: '18px',
              padding: '22px',
              background:
                'linear-gradient(145deg, rgba(20, 29, 52, 0.88), rgba(12, 18, 34, 0.92))',
              minWidth: 0,
            }}
          >
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                gap: '12px',
                alignItems: 'flex-start',
                marginBottom: '22px',
              }}
            >
              <div>
                <h2 style={{ margin: '0 0 6px', fontSize: '18px' }}>
                  Severity distribution
                </h2>
                <p style={{ margin: 0, opacity: 0.7, fontSize: '13px' }}>
                  {hasScanned
                    ? 'Breakdown of findings from the latest scan'
                    : 'Run a scan to populate the chart'}
                </p>
              </div>
              <span style={{ fontSize: '12px', opacity: 0.7, whiteSpace: 'nowrap' }}>
                {hasScanned ? `${findings.length} total` : 'No data'}
              </span>
            </div>
            {(['Critical', 'High', 'Medium', 'Low', 'Info'] as Severity[]).map(
              (severity) => {
                const count = findings.filter(
                  (finding) => finding.severity === severity,
                ).length
                const percentage = findings.length
                  ? Math.round((count / findings.length) * 100)
                  : 0
                const fill =
                  severity === 'Critical'
                    ? '#f43f5e'
                    : severity === 'High'
                      ? '#fb7185'
                      : severity === 'Medium'
                        ? '#fbbf24'
                        : severity === 'Low'
                          ? '#38bdf8'
                          : '#a5b4fc'
                return (
                  <div key={severity} style={{ marginBottom: '17px' }}>
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: '12px',
                        fontSize: '13px',
                        marginBottom: '7px',
                      }}
                    >
                      <span
                        style={{ display: 'flex', alignItems: 'center', gap: '9px' }}
                      >
                        <span
                          style={{
                            width: '8px',
                            height: '8px',
                            borderRadius: '50%',
                            background: fill,
                            display: 'inline-block',
                          }}
                        />
                        {severity}
                      </span>
                      <span
                        style={{
                          opacity: 0.82,
                          fontVariantNumeric: 'tabular-nums',
                        }}
                      >
                        {hasScanned ? `${count} · ${percentage}%` : '—'}
                      </span>
                    </div>
                    <div
                      style={{
                        height: '8px',
                        borderRadius: '999px',
                        background: 'rgba(148, 163, 184, 0.13)',
                        overflow: 'hidden',
                      }}
                    >
                      <div
                        style={{
                          height: '100%',
                          width: `${hasScanned ? percentage : 0}%`,
                          minWidth: hasScanned && count > 0 ? '4px' : 0,
                          borderRadius: '999px',
                          background: fill,
                          transition: 'width 350ms ease',
                        }}
                      />
                    </div>
                  </div>
                )
              },
            )}
            <p
              style={{
                margin: '22px 0 0',
                fontSize: '11px',
                lineHeight: 1.5,
                opacity: 0.6,
              }}
            >
              Severity is based on Semgrep rule metadata as normalized by
              SentinelAI; review findings in context before prioritizing fixes.
            </p>
          </article>

          <article
            style={{
              border: '1px solid rgba(148, 163, 184, 0.22)',
              borderRadius: '18px',
              padding: '22px',
              background:
                'linear-gradient(145deg, rgba(20, 29, 52, 0.88), rgba(12, 18, 34, 0.92))',
              minWidth: 0,
            }}
          >
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'baseline',
                gap: '8px',
              }}
            >
              <h2 style={{ margin: '0 0 6px', fontSize: '18px' }}>Risk overview</h2>
              {hasScanned && (
                <span
                  style={{
                    fontSize: '12px',
                    fontWeight: 700,
                    color: getRiskColor(repositoryRisk.band),
                  }}
                >
                  {repositoryRisk.score}/100 ({repositoryRisk.band})
                </span>
              )}
            </div>
            <p style={{ margin: '0 0 20px', opacity: 0.7, fontSize: '13px' }}>
              Automated triage score &amp; prioritization guide
            </p>
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: '1fr 1fr',
                gap: '10px',
              }}
            >
              {[
                {
                  label: 'Critical',
                  count: findings.filter((finding) => finding.severity === 'Critical')
                    .length,
                  note: 'Address immediately',
                  color: '#f43f5e',
                },
                {
                  label: 'High',
                  count: findings.filter((finding) => finding.severity === 'High')
                    .length,
                  note: 'Prioritize next',
                  color: '#fb7185',
                },
                {
                  label: 'Medium',
                  count: findings.filter((finding) => finding.severity === 'Medium')
                    .length,
                  note: 'Plan a fix',
                  color: '#fbbf24',
                },
                {
                  label: 'Low / Info',
                  count: findings.filter(
                    (finding) =>
                      finding.severity === 'Low' || finding.severity === 'Info',
                  ).length,
                  note: 'Review in context',
                  color: '#38bdf8',
                },
              ].map((item) => (
                <div
                  key={item.label}
                  style={{
                    border: '1px solid rgba(148, 163, 184, 0.18)',
                    borderRadius: '12px',
                    padding: '13px',
                    background: 'rgba(148, 163, 184, 0.045)',
                  }}
                >
                  <div
                    style={{
                      color: item.color,
                      fontSize: '11px',
                      fontWeight: 700,
                      marginBottom: '7px',
                    }}
                  >
                    {item.label}
                  </div>
                  <div
                    style={{
                      fontSize: '27px',
                      lineHeight: 1.1,
                      fontWeight: 750,
                      marginBottom: '7px',
                    }}
                  >
                    {hasScanned ? item.count : '—'}
                  </div>
                  <div style={{ fontSize: '11px', opacity: 0.65, lineHeight: 1.4 }}>
                    {item.note}
                  </div>
                </div>
              ))}
            </div>
            <div
              style={{
                marginTop: '16px',
                padding: '13px 14px',
                borderRadius: '12px',
                background: 'rgba(99, 102, 241, 0.10)',
                border: '1px solid rgba(129, 140, 248, 0.2)',
              }}
            >
              <div style={{ fontSize: '11px', opacity: 0.7, marginBottom: '5px' }}>
                Next action
              </div>
              <div style={{ fontSize: '13px', fontWeight: 650, lineHeight: 1.5 }}>
                {!hasScanned
                  ? 'Scan a repository to see recommended priorities.'
                  : findings.length === 0
                    ? 'No findings returned. Consider additional testing; this is not proof of security.'
                    : criticalCount > 0
                      ? 'Review Critical findings first and validate the impact.'
                      : findings.some((finding) => finding.severity === 'High')
                        ? 'Review High-severity findings and confirm exploitability.'
                        : 'Review each finding and address issues based on code context and impact.'}
              </div>
              {hasScanned && (
                <p
                  style={{
                    margin: '8px 0 0',
                    fontSize: '11px',
                    opacity: 0.65,
                    lineHeight: 1.4,
                  }}
                >
                  Score reflects automated severity + OWASP/CWE triage weights, not
                  confirmed exploitability.
                </p>
              )}
            </div>
          </article>
        </section>

        <section
          aria-label="OWASP Top 10:2021 dashboard"
          style={{
            border: '1px solid rgba(148, 163, 184, 0.22)',
            borderRadius: '18px',
            padding: '22px',
            margin: '0 0 28px',
            background:
              'linear-gradient(145deg, rgba(20, 29, 52, 0.88), rgba(12, 18, 34, 0.92))',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'flex-start',
              gap: '12px',
              flexWrap: 'wrap',
              marginBottom: '16px',
            }}
          >
            <div>
              <div className="eyebrow">OWASP TOP 10:2021 MAPPING</div>
              <h2 style={{ margin: '6px 0 4px', fontSize: '18px' }}>
                OWASP Top 10 breakdown
              </h2>
              <p style={{ margin: 0, opacity: 0.7, fontSize: '13px' }}>
                {hasScanned
                  ? 'Categories mapped from Semgrep metadata and CWE classification.'
                  : 'Run a scan to view OWASP Top 10:2021 categories.'}
              </p>
            </div>
            {owaspFilter !== 'All' && (
              <button
                type="button"
                onClick={() => setOwaspFilter('All')}
                style={{
                  padding: '8px 12px',
                  borderRadius: '8px',
                  border: '1px solid rgba(129, 140, 248, 0.45)',
                  background: 'rgba(79, 70, 229, 0.16)',
                  color: 'inherit',
                  fontSize: '12px',
                  cursor: 'pointer',
                }}
              >
                Show all OWASP categories
              </button>
            )}
          </div>

          {!hasScanned ? (
            <p style={{ margin: 0, fontSize: '13px', opacity: 0.7 }}>
              Awaiting scan results.
            </p>
          ) : findings.length === 0 ? (
            <p style={{ margin: 0, fontSize: '13px', opacity: 0.7 }}>
              No findings returned for this scan.
            </p>
          ) : (
            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))',
                gap: '10px',
              }}
            >
              {owaspSummary.map((item) => {
                const isSelected = owaspFilter === item.key
                return (
                  <button
                    key={item.key}
                    type="button"
                    onClick={() => setOwaspFilter(isSelected ? 'All' : item.key)}
                    style={{
                      textAlign: 'left',
                      padding: '13px 14px',
                      borderRadius: '12px',
                      border: isSelected
                        ? '1px solid rgba(129, 140, 248, 0.85)'
                        : '1px solid rgba(148, 163, 184, 0.2)',
                      background: isSelected
                        ? 'rgba(79, 70, 229, 0.22)'
                        : 'rgba(148, 163, 184, 0.045)',
                      color: 'inherit',
                      cursor: 'pointer',
                    }}
                  >
                    <div
                      style={{
                        fontSize: '11px',
                        fontWeight: 700,
                        color: '#a5b4fc',
                        marginBottom: '4px',
                      }}
                    >
                      {item.id}
                    </div>
                    <div style={{ fontSize: '13px', fontWeight: 650, marginBottom: '8px' }}>
                      {item.name}
                    </div>
                    <div style={{ fontSize: '12px', opacity: 0.8 }}>
                      {item.count} finding(s) {isSelected ? '· Filtered' : ''}
                    </div>
                  </button>
                )
              })}
              {unmappedOwaspCount > 0 && (
                <button
                  type="button"
                  onClick={() =>
                    setOwaspFilter(owaspFilter === 'UNMAPPED' ? 'All' : 'UNMAPPED')
                  }
                  style={{
                    textAlign: 'left',
                    padding: '13px 14px',
                    borderRadius: '12px',
                    border:
                      owaspFilter === 'UNMAPPED'
                        ? '1px solid rgba(148, 163, 184, 0.7)'
                        : '1px solid rgba(148, 163, 184, 0.18)',
                    background:
                      owaspFilter === 'UNMAPPED'
                        ? 'rgba(148, 163, 184, 0.16)'
                        : 'rgba(148, 163, 184, 0.03)',
                    color: 'inherit',
                    cursor: 'pointer',
                  }}
                >
                  <div
                    style={{
                      fontSize: '11px',
                      fontWeight: 700,
                      opacity: 0.75,
                      marginBottom: '4px',
                    }}
                  >
                    UNMAPPED
                  </div>
                  <div style={{ fontSize: '13px', fontWeight: 650, marginBottom: '8px' }}>
                    No OWASP Top 10:2021 tag
                  </div>
                  <div style={{ fontSize: '12px', opacity: 0.8 }}>
                    {unmappedOwaspCount} finding(s)
                  </div>
                </button>
              )}
            </div>
          )}
        </section>

        <style>{`
          @media (max-width: 900px) {
            section[aria-label="Visual security analytics"] {
              grid-template-columns: minmax(0, 1fr) !important;
            }
          }
        `}</style>

        <section className="findings-section" id="findings">
          <div className="section-heading">
            <div>
              <h2>Security findings</h2>
              <p>
                {hasScanned
                  ? `Actual findings from ${scannedRepository}`
                  : 'Run a repository scan to see real findings'}
              </p>
            </div>
            <div
              style={{
                display: 'flex',
                flexWrap: 'wrap',
                gap: '10px',
                alignItems: 'center',
                marginTop: '8px',
              }}
            >
              {hasScanned && previousScansForRepo.length > 0 && (
                <button
                  type="button"
                  onClick={() => void compareWithPreviousScan()}
                  disabled={compareLoading}
                  style={{
                    padding: '11px 14px',
                    borderRadius: '10px',
                    border: '1px solid rgba(56, 189, 248, 0.5)',
                    background: 'rgba(14, 116, 144, 0.22)',
                    color: 'inherit',
                    font: 'inherit',
                    cursor: compareLoading ? 'wait' : 'pointer',
                  }}
                >
                  {compareLoading
                    ? 'Comparing...'
                    : '⇄ Compare with previous scan'}
                </button>
              )}
              <button
                type="button"
                onClick={exportFindingsCsv}
                disabled={!hasScanned}
                style={{
                  padding: '11px 14px',
                  borderRadius: '10px',
                  border: '1px solid rgba(148, 163, 184, 0.35)',
                  background: 'rgba(15, 23, 42, 0.65)',
                  color: 'inherit',
                  font: 'inherit',
                  cursor: hasScanned ? 'pointer' : 'not-allowed',
                  opacity: hasScanned ? 1 : 0.5,
                }}
              >
                Export CSV ↓
              </button>
              <button
                type="button"
                onClick={exportFindingsPdf}
                disabled={!hasScanned}
                style={{
                  padding: '11px 14px',
                  borderRadius: '10px',
                  border: '1px solid rgba(99, 102, 241, 0.55)',
                  background: 'rgba(79, 70, 229, 0.18)',
                  color: 'inherit',
                  font: 'inherit',
                  cursor: hasScanned ? 'pointer' : 'not-allowed',
                  opacity: hasScanned ? 1 : 0.5,
                }}
              >
                Download PDF report ↗
              </button>
            </div>
          </div>

          {compareError && (
            <div
              className="demo-notice error-notice"
              role="alert"
              style={{ marginTop: '14px' }}
            >
              {compareError}
            </div>
          )}

          {scanComparison && (
            <div
              style={{
                marginTop: '16px',
                padding: '16px 18px',
                borderRadius: '14px',
                border: '1px solid rgba(56, 189, 248, 0.35)',
                background: 'rgba(15, 23, 42, 0.7)',
                display: 'grid',
                gap: '10px',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: '8px',
                }}
              >
                <strong>
                  Scan Diff vs{' '}
                  {new Date(scanComparison.baselineScannedAt).toLocaleString()}
                </strong>
                <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
                  <button
                    type="button"
                    onClick={() => setShowDiffDetails((prev) => !prev)}
                    style={{
                      background: 'rgba(148, 163, 184, 0.12)',
                      border: '1px solid rgba(148, 163, 184, 0.28)',
                      borderRadius: '7px',
                      padding: '4px 9px',
                      color: 'inherit',
                      fontSize: '12px',
                      cursor: 'pointer',
                    }}
                  >
                    {showDiffDetails ? 'Hide details' : 'Show details'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setScanComparison(null)}
                    style={{
                      background: 'transparent',
                      border: 'none',
                      color: 'inherit',
                      cursor: 'pointer',
                    }}
                  >
                    Dismiss ✕
                  </button>
                </div>
              </div>
              <div
                style={{
                  display: 'flex',
                  gap: '16px',
                  flexWrap: 'wrap',
                  fontSize: '13px',
                }}
              >
                <span>
                  Risk Score: {scanComparison.baselineRiskScore}/100 →{' '}
                  <strong>{repositoryRisk.score}/100</strong> (
                  {scanComparison.riskDelta > 0
                    ? `+${scanComparison.riskDelta}`
                    : scanComparison.riskDelta}
                  )
                </span>
                <span style={{ color: '#fb7185' }}>
                  New: {scanComparison.newFindings.length}
                </span>
                <span style={{ color: '#34d399' }}>
                  Fixed: {scanComparison.fixedFindings.length}
                </span>
                <span style={{ opacity: 0.8 }}>
                  Unchanged: {scanComparison.unchangedCount}
                </span>
              </div>

              {showDiffDetails && (
                <div
                  style={{
                    display: 'grid',
                    gap: '8px',
                    marginTop: '4px',
                    fontSize: '12px',
                  }}
                >
                  {scanComparison.newFindings.length > 0 && (
                    <div>
                      <strong style={{ color: '#fb7185' }}>New findings:</strong>
                      <ul style={{ margin: '4px 0 0', paddingLeft: '18px' }}>
                        {scanComparison.newFindings.map((item, idx) => (
                          <li key={`new-${item.ruleId}-${item.file}-${item.line}-${idx}`}>
                            <code>{item.ruleId}</code> — {item.file}:{item.line}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {scanComparison.fixedFindings.length > 0 && (
                    <div>
                      <strong style={{ color: '#34d399' }}>Fixed findings:</strong>
                      <ul style={{ margin: '4px 0 0', paddingLeft: '18px' }}>
                        {scanComparison.fixedFindings.map((item, idx) => (
                          <li key={`fixed-${item.ruleId}-${item.file}-${item.line}-${idx}`}>
                            <code>{item.ruleId}</code> — {item.file}:{item.line}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {scanComparison.newFindings.length === 0 &&
                    scanComparison.fixedFindings.length === 0 && (
                      <span style={{ opacity: 0.75 }}>
                        No new or resolved findings compared with this baseline scan.
                      </span>
                    )}
                </div>
              )}
            </div>
          )}

          {hasScanned && findings.length > 0 && (
            <>
              <div
                className="finding-filters"
                style={{
                  display: 'flex',
                  flexWrap: 'wrap',
                  gap: '12px',
                  margin: '18px 0',
                  alignItems: 'center',
                }}
              >
                <input
                  type="search"
                  value={searchTerm}
                  onChange={(event) => setSearchTerm(event.target.value)}
                  placeholder="Search by rule, message, file, CWE, or OWASP..."
                  aria-label="Search security findings"
                  style={{
                    flex: '1 1 240px',
                    minWidth: '180px',
                    padding: '12px 14px',
                    borderRadius: '10px',
                    border: '1px solid rgba(148, 163, 184, 0.3)',
                    background: 'rgba(15, 23, 42, 0.65)',
                    color: 'inherit',
                    font: 'inherit',
                    outlineOffset: '2px',
                  }}
                />
                <select
                  value={severityFilter}
                  onChange={(event) =>
                    setSeverityFilter(event.target.value as 'All' | Severity)
                  }
                  aria-label="Filter findings by severity"
                  style={{
                    flex: '0 0 165px',
                    padding: '12px 14px',
                    borderRadius: '10px',
                    border: '1px solid rgba(148, 163, 184, 0.3)',
                    background: 'rgba(15, 23, 42, 0.65)',
                    color: 'inherit',
                    font: 'inherit',
                  }}
                >
                  <option value="All">All severities</option>
                  <option value="Critical">Critical</option>
                  <option value="High">High</option>
                  <option value="Medium">Medium</option>
                  <option value="Low">Low</option>
                  <option value="Info">Info</option>
                </select>
                <select
                  value={owaspFilter}
                  onChange={(event) => setOwaspFilter(event.target.value)}
                  aria-label="Filter findings by OWASP Top 10 category"
                  style={{
                    flex: '0 1 220px',
                    minWidth: '180px',
                    padding: '12px 14px',
                    borderRadius: '10px',
                    border: '1px solid rgba(148, 163, 184, 0.3)',
                    background: 'rgba(15, 23, 42, 0.65)',
                    color: 'inherit',
                    font: 'inherit',
                  }}
                >
                  <option value="All">All OWASP categories</option>
                  {OWASP_TOP_10_ORDER.map((id) => (
                    <option key={id} value={id}>
                      {id} · {OWASP_TOP_10_NAMES[id]}
                    </option>
                  ))}
                  <option value="UNMAPPED">Unmapped OWASP</option>
                </select>
                <select
                  value={sortOrder}
                  onChange={(event) =>
                    setSortOrder(event.target.value as typeof sortOrder)
                  }
                  aria-label="Sort security findings"
                  style={{
                    flex: '0 1 200px',
                    minWidth: '165px',
                    padding: '12px 14px',
                    borderRadius: '10px',
                    border: '1px solid rgba(148, 163, 184, 0.3)',
                    background: 'rgba(15, 23, 42, 0.65)',
                    color: 'inherit',
                    font: 'inherit',
                  }}
                >
                  <option value="risk-desc">Sort: Highest risk score</option>
                  <option value="severity-desc">Sort: Highest severity</option>
                  <option value="severity-asc">Sort: Lowest severity</option>
                  <option value="file-asc">Sort: File A–Z</option>
                  <option value="file-desc">Sort: File Z–A</option>
                  <option value="line-asc">Sort: File and line</option>
                </select>
                <button
                  type="button"
                  onClick={() => {
                    setSearchTerm('')
                    setSeverityFilter('All')
                    setOwaspFilter('All')
                    setSortOrder('risk-desc')
                  }}
                  style={{
                    padding: '12px 14px',
                    borderRadius: '10px',
                    border: '1px solid rgba(148, 163, 184, 0.3)',
                    background: 'transparent',
                    color: 'inherit',
                    font: 'inherit',
                    cursor: 'pointer',
                  }}
                >
                  Clear filters
                </button>
              </div>
              <div
                role="status"
                aria-live="polite"
                style={{
                  flex: '1 1 100%',
                  fontSize: '12px',
                  opacity: 0.72,
                  padding: '0 2px 2px',
                }}
              >
                Showing {filteredFindings.length} of {findings.length} finding(s)
                {(searchTerm.trim() ||
                  severityFilter !== 'All' ||
                  owaspFilter !== 'All')
                  ? ' · Filters active'
                  : ''}
              </div>
            </>
          )}

          <div className="findings-table">
            <div className="table-header">
              <span>FINDING</span>
              <span>FILE LOCATION</span>
              <span>SEVERITY</span>
              <span>RISK / STATUS</span>
            </div>

            {!hasScanned && (
              <div className="empty-findings">
                <p>No scan results to display yet.</p>
                <span>Enter a GitHub repository URL above to start a scan.</span>
              </div>
            )}

            {hasScanned && findings.length === 0 && (
              <div className="empty-findings">
                <p>No findings were returned by Semgrep.</p>
                <span>
                  This does not guarantee that the repository is free of security
                  vulnerabilities.
                </span>
              </div>
            )}

            {hasScanned &&
              findings.length > 0 &&
              filteredFindings.length === 0 && (
                <div className="empty-findings">
                  <p>No findings match your filters.</p>
                  <span>
                    Try another search term, OWASP category, or severity.
                  </span>
                </div>
              )}

            {filteredFindings.map((finding, index) => {
              const risk = getFindingRisk(finding)
              return (
                <article
                  className="finding-row"
                  key={`${finding.ruleId}-${finding.file}-${finding.line}-${index}`}
                  role="button"
                  tabIndex={0}
                  aria-label={`View details for ${finding.ruleId}`}
                  onClick={() => selectFinding(finding)}
                  onKeyDown={(event) => {
                    if (event.key === 'Enter' || event.key === ' ') {
                      event.preventDefault()
                      selectFinding(finding)
                    }
                  }}
                  style={{ cursor: 'pointer' }}
                >
                  <div className="finding-title">
                    <div
                      className={`finding-symbol ${finding.severity.toLowerCase()}`}
                    >
                      !
                    </div>

                    <div>
                      <strong>{finding.ruleId}</strong>
                      <div
                        style={{
                          marginTop: '4px',
                          marginBottom: '4px',
                          display: 'flex',
                          gap: '6px',
                          flexWrap: 'wrap',
                        }}
                      >
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '2px 8px',
                            borderRadius: '999px',
                            fontSize: '11px',
                            fontWeight: 600,
                            background: finding.owaspCategory
                              ? 'rgba(99, 102, 241, 0.16)'
                              : 'rgba(148, 163, 184, 0.12)',
                            border: finding.owaspCategory
                              ? '1px solid rgba(129, 140, 248, 0.45)'
                              : '1px solid rgba(148, 163, 184, 0.25)',
                            color: finding.owaspCategory ? '#c7d2fe' : '#94a3b8',
                          }}
                        >
                          {getOwaspBadgeLabel(finding.owaspCategory)}
                        </span>
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '2px 8px',
                            borderRadius: '999px',
                            fontSize: '11px',
                            fontWeight: 700,
                            background: 'rgba(15, 23, 42, 0.7)',
                            border: '1px solid rgba(148, 163, 184, 0.28)',
                            color: getRiskColor(risk.band),
                          }}
                        >
                          Risk {risk.score} · {risk.band}
                        </span>
                      </div>
                      <p>{finding.message}</p>
                    </div>
                  </div>

                  <code>
                    {finding.file}:{finding.line}
                  </code>

                  <div>
                    <span className={`severity ${finding.severity.toLowerCase()}`}>
                      {finding.severity}
                    </span>
                  </div>

                  <span className="status-label">Detected · {risk.score}/100</span>
                </article>
              )
            })}
          </div>

          <div className="table-footer">
            <span>
              {hasScanned
                ? `Showing ${filteredFindings.length} of ${findings.length} finding(s)`
                : 'No scan performed'}
            </span>
            <span>Findings are provided by Semgrep OSS.</span>
          </div>

          {selectedFinding &&
            (() => {
              const selectedRisk = getFindingRisk(selectedFinding)
              return (
                <section
                  className="finding-detail-panel"
                  aria-labelledby="finding-detail-title"
                  style={{
                    marginTop: '20px',
                    padding: 'clamp(16px, 3vw, 28px)',
                    border: '1px solid rgba(148, 163, 184, 0.3)',
                    borderRadius: '14px',
                    background: 'rgba(15, 23, 42, 0.55)',
                    boxSizing: 'border-box',
                    width: '100%',
                    maxWidth: '100%',
                    minWidth: 0,
                    textAlign: 'left',
                    overflowWrap: 'anywhere',
                  }}
                >
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'flex-start',
                      gap: '16px',
                      flexWrap: 'wrap',
                    }}
                  >
                    <div>
                      <p className="eyebrow">VULNERABILITY DETAILS</p>
                      <h2 id="finding-detail-title">{selectedFinding.ruleId}</h2>
                      <div
                        style={{
                          marginTop: '8px',
                          display: 'flex',
                          gap: '8px',
                          flexWrap: 'wrap',
                        }}
                      >
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '3px 10px',
                            borderRadius: '999px',
                            fontSize: '12px',
                            fontWeight: 600,
                            background: selectedFinding.owaspCategory
                              ? 'rgba(99, 102, 241, 0.18)'
                              : 'rgba(148, 163, 184, 0.14)',
                            border: selectedFinding.owaspCategory
                              ? '1px solid rgba(129, 140, 248, 0.5)'
                              : '1px solid rgba(148, 163, 184, 0.28)',
                            color: selectedFinding.owaspCategory
                              ? '#c7d2fe'
                              : '#94a3b8',
                          }}
                        >
                          OWASP Top 10:2021 ·{' '}
                          {getOwaspBadgeLabel(selectedFinding.owaspCategory)}
                        </span>
                        <span
                          style={{
                            display: 'inline-block',
                            padding: '3px 10px',
                            borderRadius: '999px',
                            fontSize: '12px',
                            fontWeight: 700,
                            background: 'rgba(15, 23, 42, 0.7)',
                            border: '1px solid rgba(148, 163, 184, 0.3)',
                            color: getRiskColor(selectedRisk.band),
                          }}
                        >
                          Triage Risk: {selectedRisk.score}/100 ({selectedRisk.band})
                        </span>
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => selectFinding(null)}
                      aria-label="Close vulnerability details"
                      style={{
                        padding: '8px 12px',
                        borderRadius: '8px',
                        border: '1px solid rgba(148, 163, 184, 0.3)',
                        background: 'transparent',
                        color: 'inherit',
                        cursor: 'pointer',
                      }}
                    >
                      Close ✕
                    </button>
                  </div>

                  <p
                    style={{
                      lineHeight: 1.7,
                      textAlign: 'left',
                      overflowWrap: 'anywhere',
                    }}
                  >
                    {selectedFinding.message}
                  </p>

                  <div
                    style={{
                      display: 'grid',
                      gap: '20px',
                      marginTop: '18px',
                      width: '100%',
                      minWidth: 0,
                      textAlign: 'left',
                    }}
                  >
                    <div>
                      <strong>Severity</strong>
                      <p>{selectedFinding.severity}</p>
                    </div>
                    <div>
                      <strong>Risk triage score</strong>
                      <p>
                        {selectedRisk.score}/100 ({selectedRisk.band}) — automated
                        prioritization estimate based on severity and OWASP/CWE
                        context, not confirmed exploitability.
                      </p>
                    </div>
                    <div>
                      <strong>OWASP Top 10:2021</strong>
                      <p>{getOwaspBadgeLabel(selectedFinding.owaspCategory)}</p>
                    </div>
                    <div>
                      <strong>Affected location</strong>
                      <p>
                        <code>
                          {selectedFinding.file}:{selectedFinding.line}
                        </code>
                      </p>
                    </div>

                    <div
                      style={{
                        padding: '16px',
                        borderRadius: '12px',
                        border: '1px solid rgba(129, 140, 248, 0.35)',
                        background: 'rgba(79, 70, 229, 0.10)',
                      }}
                    >
                      <div
                        style={{
                          display: 'flex',
                          justifyContent: 'space-between',
                          alignItems: 'center',
                          gap: '12px',
                          flexWrap: 'wrap',
                        }}
                      >
                        <div>
                          <strong>AI Security Assistant</strong>
                          <p
                            style={{
                              margin: '4px 0 0',
                              fontSize: '12px',
                              opacity: 0.78,
                            }}
                          >
                            Generate a grounded root-cause explanation and code
                            patch for this finding.
                          </p>
                        </div>
                        <button
                          type="button"
                          onClick={() => void requestAiExplanation(selectedFinding)}
                          disabled={aiLoading}
                          style={{
                            padding: '9px 14px',
                            borderRadius: '9px',
                            border: '1px solid rgba(129, 140, 248, 0.6)',
                            background: 'rgba(79, 70, 229, 0.28)',
                            color: 'inherit',
                            font: 'inherit',
                            fontWeight: 600,
                            cursor: aiLoading ? 'wait' : 'pointer',
                          }}
                        >
                          {aiLoading
                            ? 'Analyzing...'
                            : '✳ Explain & Patch with AI'}
                        </button>
                      </div>

                      {aiError && (
                        <p
                          style={{
                            color: '#fca5a5',
                            marginTop: '10px',
                            fontSize: '13px',
                          }}
                        >
                          {aiError}
                        </p>
                      )}

                      {aiExplanation && (
                        <div
                          style={{
                            marginTop: '14px',
                            display: 'grid',
                            gap: '12px',
                          }}
                        >
                          <div style={{ fontSize: '11px', opacity: 0.75 }}>
                            Source:{' '}
                            {aiExplanation.source === 'gemini-ai'
                              ? 'Gemini AI (grounded to Semgrep finding)'
                              : 'Rule & AST context analyzer (set GEMINI_API_KEY for live LLM patches)'}
                          </div>
                          <div>
                            <strong>Root cause</strong>
                            <p style={{ margin: '4px 0 0', lineHeight: 1.65 }}>
                              {aiExplanation.rootCause}
                            </p>
                          </div>
                          <div>
                            <strong>Security impact</strong>
                            <p style={{ margin: '4px 0 0', lineHeight: 1.65 }}>
                              {aiExplanation.impact}
                            </p>
                          </div>
                          <div>
                            <strong>Suggested secure patch</strong>
                            <pre
                              style={{
                                padding: '12px',
                                borderRadius: '8px',
                                border: '1px solid rgba(148, 163, 184, 0.25)',
                                background: 'rgba(2, 6, 23, 0.8)',
                                whiteSpace: 'pre-wrap',
                                overflowWrap: 'anywhere',
                                fontSize: '0.84rem',
                                marginTop: '6px',
                              }}
                            >
                              <code>{aiExplanation.patchedCode}</code>
                            </pre>
                          </div>
                          {aiExplanation.verificationSteps.length > 0 && (
                            <div>
                              <strong>AI verification steps</strong>
                              <ul
                                style={{
                                  margin: '4px 0 0',
                                  paddingLeft: '20px',
                                  lineHeight: 1.65,
                                }}
                              >
                                {aiExplanation.verificationSteps.map((step) => (
                                  <li key={step}>{step}</li>
                                ))}
                              </ul>
                            </div>
                          )}
                        </div>
                      )}
                    </div>

                    <div
                      style={{
                        width: '100%',
                        maxWidth: '100%',
                        minWidth: 0,
                        textAlign: 'left',
                      }}
                    >
                      <strong>Affected source code</strong>
                      <p
                        style={{
                          lineHeight: 1.6,
                          opacity: 0.85,
                          overflowWrap: 'anywhere',
                          textAlign: 'left',
                        }}
                      >
                        {selectedFinding.sourceCode &&
                        selectedFinding.sourceCode.length > 0
                          ? `Showing source lines around line ${selectedFinding.line}. The highlighted line is the location reported by Semgrep.`
                          : 'Source excerpt was not returned by the backend. Update the backend to include sourceCode in each finding.'}
                      </p>
                      {selectedFinding.sourceCode &&
                        selectedFinding.sourceCode.length > 0 && (
                          <pre
                            style={{
                              display: 'block',
                              boxSizing: 'border-box',
                              width: '100%',
                              maxWidth: '100%',
                              minWidth: 0,
                              whiteSpace: 'pre-wrap',
                              overflowWrap: 'anywhere',
                              wordBreak: 'break-word',
                              overflowX: 'auto',
                              overflowY: 'auto',
                              padding: '14px',
                              borderRadius: '10px',
                              border: '1px solid rgba(148, 163, 184, 0.25)',
                              background: 'rgba(2, 6, 23, 0.8)',
                              lineHeight: 1.65,
                              fontSize: '0.82rem',
                              textAlign: 'left',
                              margin: '10px 0 0',
                            }}
                          >
                            <code>
                              {selectedFinding.sourceCode.map((sourceLine) => (
                                <div
                                  key={sourceLine.line}
                                  style={{
                                    display: 'block',
                                    minWidth: 0,
                                    overflowWrap: 'anywhere',
                                    wordBreak: 'break-word',
                                    padding: '1px 8px',
                                    margin: '0 -8px',
                                    background:
                                      sourceLine.line === selectedFinding.line
                                        ? 'rgba(248, 113, 113, 0.2)'
                                        : 'transparent',
                                    borderLeft:
                                      sourceLine.line === selectedFinding.line
                                        ? '3px solid #f87171'
                                        : '3px solid transparent',
                                  }}
                                >
                                  <span
                                    style={{
                                      display: 'inline-block',
                                      width: '48px',
                                      opacity: 0.6,
                                      userSelect: 'none',
                                    }}
                                  >
                                    {sourceLine.line}
                                  </span>
                                  {sourceLine.text || ' '}
                                  {sourceLine.line === selectedFinding.line
                                    ? '  ← finding location'
                                    : ''}
                                </div>
                              ))}
                            </code>
                          </pre>
                        )}
                    </div>
                    <div>
                      <strong>Why it matters</strong>
                      <p style={{ lineHeight: 1.7 }}>
                        {getRemediationPlan(selectedFinding).whyItMatters}
                      </p>
                    </div>
                    <div>
                      <strong>Recommended fix</strong>
                      <p style={{ lineHeight: 1.7 }}>
                        {getRemediationPlan(selectedFinding).title}
                      </p>
                      <ol style={{ lineHeight: 1.8, paddingLeft: '22px' }}>
                        {getRemediationPlan(selectedFinding).steps.map((step) => (
                          <li key={step}>{step}</li>
                        ))}
                      </ol>
                    </div>
                    <div>
                      <strong>
                        {getRemediationPlan(selectedFinding).exampleLabel}
                      </strong>
                      <pre
                        style={{
                          display: 'block',
                          boxSizing: 'border-box',
                          width: '100%',
                          maxWidth: '100%',
                          minWidth: 0,
                          whiteSpace: 'pre-wrap',
                          overflowWrap: 'anywhere',
                          wordBreak: 'break-word',
                          overflowX: 'auto',
                          padding: '16px',
                          borderRadius: '10px',
                          border: '1px solid rgba(148, 163, 184, 0.25)',
                          background: 'rgba(2, 6, 23, 0.65)',
                          lineHeight: 1.6,
                          fontSize: '0.9rem',
                          textAlign: 'left',
                          margin: '10px 0',
                        }}
                      >
                        <code>{getRemediationPlan(selectedFinding).example}</code>
                      </pre>
                      <p style={{ lineHeight: 1.7, opacity: 0.85 }}>
                        Example only: review the actual repository code and adapt
                        this pattern to its language, framework, and intended
                        behavior before applying it.
                      </p>
                    </div>
                    <div>
                      <strong>How to verify the fix</strong>
                      <ul style={{ lineHeight: 1.8, paddingLeft: '22px' }}>
                        {getRemediationPlan(selectedFinding).verification.map(
                          (step) => (
                            <li key={step}>{step}</li>
                          ),
                        )}
                      </ul>
                    </div>
                    {(() => {
                      const guidance = getRemediationGuidance(selectedFinding)
                      const metadataItems: Array<[string, unknown]> = [
                        [
                          'Risk Triage Score',
                          `${selectedRisk.score}/100 (${selectedRisk.band})`,
                        ],
                        [
                          'OWASP Top 10:2021',
                          getOwaspBadgeLabel(selectedFinding.owaspCategory),
                        ],
                        ['CWE', guidance.cwe],
                        ['Category', guidance.category],
                        ['Technology', guidance.technology],
                      ]
                      const availableMetadata = metadataItems.filter(
                        ([, value]) => value !== undefined && value !== null,
                      )
                      return availableMetadata.length > 0 ||
                        guidance.references.length > 0 ? (
                        <div>
                          <strong>Additional rule metadata</strong>
                          {availableMetadata.map(([label, value]) => (
                            <p key={label}>
                              {label}:{' '}
                              {Array.isArray(value)
                                ? value.join(', ')
                                : String(value)}
                            </p>
                          ))}
                          {guidance.references.map((reference) => (
                            <p key={reference}>
                              <a
                                href={reference}
                                target="_blank"
                                rel="noreferrer"
                              >
                                {reference}
                              </a>
                            </p>
                          ))}
                        </div>
                      ) : null
                    })()}
                  </div>
                </section>
              )
            })()}
        </section>

        <section
          id="history"
          aria-labelledby="history-title"
          style={{
            marginTop: '28px',
            padding: 'clamp(18px, 3vw, 26px)',
            border: '1px solid rgba(148, 163, 184, 0.22)',
            borderRadius: '18px',
            background:
              'linear-gradient(145deg, rgba(20, 29, 52, 0.88), rgba(12, 18, 34, 0.92))',
          }}
        >
          <div
            style={{
              display: 'flex',
              justifyContent: 'space-between',
              alignItems: 'center',
              gap: '14px',
              flexWrap: 'wrap',
              marginBottom: '18px',
            }}
          >
            <div>
              <div className="eyebrow">YOUR PREVIOUS ANALYSES</div>
              <h2 id="history-title" style={{ margin: '6px 0' }}>
                Scan history
              </h2>
              <p style={{ margin: 0, opacity: 0.7, fontSize: '13px' }}>
                Reopen saved results without scanning the repository again.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void loadScanHistory()}
              disabled={historyLoading}
              style={{
                padding: '10px 14px',
                borderRadius: '10px',
                border: '1px solid rgba(148, 163, 184, 0.3)',
                background: 'rgba(15, 23, 42, 0.65)',
                color: 'inherit',
                font: 'inherit',
                cursor: historyLoading ? 'wait' : 'pointer',
                opacity: historyLoading ? 0.65 : 1,
              }}
            >
              {historyLoading ? 'Refreshing...' : '↻ Refresh history'}
            </button>
          </div>

          {historyError && (
            <div
              className="demo-notice error-notice"
              role="alert"
              style={{ marginBottom: '14px' }}
            >
              {historyError}
            </div>
          )}

          {historyLoading && scanHistory.length === 0 ? (
            <p style={{ opacity: 0.7 }}>Loading saved scans...</p>
          ) : scanHistory.length === 0 ? (
            <div className="empty-findings">
              <p>No saved scans yet.</p>
              <span>
                Complete a repository scan and it will appear here automatically.
              </span>
            </div>
          ) : (
            <div style={{ display: 'grid', gap: '12px' }}>
              {scanHistory.map((scan) => (
                <article
                  key={scan.id}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    flexWrap: 'wrap',
                    gap: '16px',
                    padding: '16px',
                    borderRadius: '12px',
                    border: '1px solid rgba(148, 163, 184, 0.18)',
                    background: 'rgba(148, 163, 184, 0.045)',
                  }}
                >
                  <div style={{ minWidth: 0, flex: '1 1 280px' }}>
                    <strong
                      style={{ display: 'block', overflowWrap: 'anywhere' }}
                    >
                      {scan.repositoryUrl.replace('https://github.com/', '')}
                    </strong>
                    <p style={{ margin: '6px 0', fontSize: '12px', opacity: 0.68 }}>
                      {new Date(scan.scannedAt).toLocaleString()}
                    </p>
                    <div
                      style={{
                        display: 'flex',
                        gap: '8px',
                        flexWrap: 'wrap',
                        fontSize: '12px',
                      }}
                    >
                      <span>{scan.findingCount} finding(s)</span>
                      <span style={{ color: '#fb7185' }}>
                        High: {scan.severityCounts?.ERROR ?? 0}
                      </span>
                      <span style={{ color: '#fbbf24' }}>
                        Medium: {scan.severityCounts?.WARNING ?? 0}
                      </span>
                      <span style={{ color: '#a5b4fc' }}>
                        Info: {scan.severityCounts?.INFO ?? 0}
                      </span>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: '9px', flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      onClick={() => void openSavedScan(scan.id)}
                      disabled={openingHistoryId === scan.id}
                      style={{
                        padding: '9px 13px',
                        borderRadius: '9px',
                        border: '1px solid rgba(99, 102, 241, 0.55)',
                        background: 'rgba(79, 70, 229, 0.2)',
                        color: 'inherit',
                        font: 'inherit',
                        cursor: 'pointer',
                      }}
                    >
                      {openingHistoryId === scan.id ? 'Opening...' : 'View results'}
                    </button>
                    <button
                      type="button"
                      onClick={() => void deleteSavedScan(scan.id)}
                      disabled={deletingHistoryId === scan.id}
                      style={{
                        padding: '9px 13px',
                        borderRadius: '9px',
                        border: '1px solid rgba(248, 113, 113, 0.35)',
                        background: 'rgba(127, 29, 29, 0.16)',
                        color: '#fca5a5',
                        font: 'inherit',
                        cursor: 'pointer',
                      }}
                    >
                      {deletingHistoryId === scan.id ? 'Deleting...' : 'Delete'}
                    </button>
                  </div>
                </article>
              ))}
            </div>
          )}
        </section>

        <footer className="footer">
          <span>SentinelAI · Intelligent Application Security</span>
          <span>Student project · Development preview</span>
        </footer>
      </main>
    </div>
  )
}

export default App