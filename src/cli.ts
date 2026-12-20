#!/usr/bin/env node
import { existsSync, statSync, writeFileSync } from 'node:fs'
import { basename, resolve } from 'node:path'
import { auditProject } from './audit.js'
import { markdownReport, textReport } from './report.js'
import { rules } from './rules/index.js'
import { loadProject } from './scan.js'
import { severityOrder, type Severity } from './types.js'

const HELP = `
vibe-audit [folder] [options]

Finds the security holes AI coding tools often leave in Lovable, Bolt, Cursor,
v0 and Claude Code projects. Runs locally; your code never leaves your machine.

Options
  --json             Print findings as JSON
  --md <file>        Also write a Markdown report you can share
  --fail-on <level>  Exit with code 1 at this level or above (default: high)
                     critical | high | medium | low | none
  --rules            List the checks
  -h, --help         Show this help
`

function main(argv: string[]): number {
  const args = [...argv]
  if (args.includes('-h') || args.includes('--help')) {
    console.log(HELP)
    return 0
  }
  if (args.includes('--rules')) {
    for (const r of rules) console.log(`${r.id.padEnd(28)} ${r.description}`)
    return 0
  }

  const take = (flag: string) => {
    const i = args.indexOf(flag)
    if (i === -1) return undefined
    const value = args[i + 1]
    args.splice(i, 2)
    return value
  }
  const json = args.includes('--json')
  if (json) args.splice(args.indexOf('--json'), 1)
  const md = take('--md')
  const failOn = (take('--fail-on') ?? 'high') as Severity | 'none'
  if (failOn !== 'none' && !severityOrder.includes(failOn)) {
    console.error(`Unknown level "${failOn}". Use critical, high, medium, low or none.`)
    return 2
  }

  const target = resolve(args[0] ?? '.')
  if (!existsSync(target) || !statSync(target).isDirectory()) {
    console.error(`Folder not found: ${target}`)
    return 2
  }

  const project = loadProject(target)
  const findings = auditProject(project)

  if (json) console.log(JSON.stringify({ scanned: project.files.length, findings }, null, 2))
  else console.log(textReport(findings, project.files.length))

  if (md) {
    writeFileSync(md, markdownReport(findings, project.files.length, basename(target)))
    if (!json) console.log(`  Markdown report saved to ${md}\n`)
  }

  if (failOn === 'none') return 0
  const limit = severityOrder.indexOf(failOn)
  return findings.some((f) => severityOrder.indexOf(f.severity) <= limit) ? 1 : 0
}

process.exitCode = main(process.argv.slice(2))
