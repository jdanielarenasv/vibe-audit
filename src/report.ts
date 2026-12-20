import { severityOrder, type Finding, type Severity } from './types.js'

const useColor = process.stdout.isTTY && !process.env.NO_COLOR
const paint = (code: string) => (s: string) => (useColor || process.env.FORCE_COLOR ? `\x1b[${code}m${s}\x1b[0m` : s)
const bold = paint('1')
const dim = paint('2')
const colors: Record<Severity, (s: string) => string> = {
  critical: paint('1;41;97'),
  high: paint('1;31'),
  medium: paint('1;33'),
  low: paint('1;36'),
}

export function counts(findings: Finding[]): Record<Severity, number> {
  const c = { critical: 0, high: 0, medium: 0, low: 0 }
  for (const f of findings) c[f.severity]++
  return c
}

const where = (f: Finding) => (f.line ? `${f.file}:${f.line}` : f.file)

export function textReport(findings: Finding[], scanned: number): string {
  const out: string[] = ['', bold('vibe-audit') + dim(` · ${scanned} files scanned`), '']
  if (findings.length === 0) {
    out.push('  No issues found by these checks. That is a good start, not a guarantee.', '')
    return out.join('\n')
  }
  for (const f of findings) {
    out.push(`  ${colors[f.severity](` ${f.severity.toUpperCase()} `)} ${bold(f.title)}`)
    out.push(`  ${dim(where(f))}${f.evidence ? dim('  ' + f.evidence) : ''}`)
    out.push(`  Why: ${f.why}`)
    out.push(`  Fix: ${f.fix}`, '')
  }
  const c = counts(findings)
  out.push(
    '  ' +
      severityOrder
        .filter((s) => c[s] > 0)
        .map((s) => colors[s](` ${c[s]} ${s} `))
        .join(' '),
    '',
  )
  return out.join('\n')
}

export function markdownReport(findings: Finding[], scanned: number, target: string): string {
  const c = counts(findings)
  const lines = [
    `# Security audit: ${target}`,
    '',
    `Scanned ${scanned} files with [vibe-audit](https://github.com/jdanielarenasv/vibe-audit).`,
    '',
    `| Critical | High | Medium | Low |`,
    `|---|---|---|---|`,
    `| ${c.critical} | ${c.high} | ${c.medium} | ${c.low} |`,
    '',
  ]
  for (const s of severityOrder) {
    const group = findings.filter((f) => f.severity === s)
    if (group.length === 0) continue
    lines.push(`## ${s[0].toUpperCase() + s.slice(1)}`, '')
    for (const f of group) {
      lines.push(`### ${f.title}`, '', `- **Where:** \`${where(f)}\``)
      if (f.evidence) lines.push(`- **Evidence:** \`${f.evidence.replace(/`/g, "'")}\``)
      lines.push(`- **Why it matters:** ${f.why}`, `- **How to fix:** ${f.fix}`, '')
    }
  }
  if (findings.length === 0) lines.push('No issues found by these checks.', '')
  return lines.join('\n')
}
