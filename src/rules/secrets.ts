import { lineOf, mask } from '../scan.js'
import type { Finding, Rule, SourceFile } from '../types.js'

/** Local env files are expected to hold secrets; the env-files rule checks they are not committed. */
export const isLocalEnvFile = (path: string) => {
  const name = path.split('/').pop() ?? ''
  return /^\.env(\.[\w-]+)?$/.test(name) && !/\.(example|sample|template)$/.test(name)
}

const PATTERNS: { name: string; re: RegExp }[] = [
  { name: 'Anthropic API key', re: /sk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: 'OpenAI API key', re: /sk-(?:proj-)?[A-Za-z0-9_-]{32,}/g },
  { name: 'Stripe secret key', re: /(?:sk|rk)_live_[A-Za-z0-9]{20,}/g },
  { name: 'Supabase secret key', re: /sb_secret_[A-Za-z0-9_-]{20,}/g },
  { name: 'AWS access key', re: /AKIA[0-9A-Z]{16}/g },
  { name: 'GitHub token', re: /gh[pousr]_[A-Za-z0-9]{36,}/g },
  { name: 'Slack token', re: /xox[abprs]-[A-Za-z0-9-]{10,}/g },
  { name: 'Resend API key', re: /re_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}/g },
]

const JWT = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g

function jwtRole(token: string): string | undefined {
  try {
    const payload = token.split('.')[1]
    const json = JSON.parse(Buffer.from(payload.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'))
    return typeof json.role === 'string' ? json.role : undefined
  } catch {
    return undefined
  }
}

function scanFile(file: SourceFile): Finding[] {
  const findings: Finding[] = []

  for (const { name, re } of PATTERNS) {
    for (const m of file.content.matchAll(re)) {
      // Anthropic keys also match the generic OpenAI pattern.
      if (name === 'OpenAI API key' && m[0].startsWith('sk-ant-')) continue
      findings.push({
        rule: 'hardcoded-secret',
        severity: 'critical',
        title: `${name} written in the code`,
        file: file.path,
        line: lineOf(file.content, m.index ?? 0),
        evidence: mask(m[0]),
        why: 'Anyone who can read this file (the repo, the browser bundle or a leaked zip) can use your account and run up charges or read your data.',
        fix: 'Revoke this key now in the provider dashboard, create a new one and load it from a server-side environment variable.',
      })
    }
  }

  for (const m of file.content.matchAll(JWT)) {
    if (jwtRole(m[0]) !== 'service_role') continue
    findings.push({
      rule: 'supabase-service-role-key',
      severity: 'critical',
      title: 'Supabase service_role key in the code',
      file: file.path,
      line: lineOf(file.content, m.index ?? 0),
      evidence: mask(m[0]),
      why: 'The service_role key bypasses Row Level Security: whoever has it can read, change and delete every row in your database.',
      fix: 'Rotate the key in Supabase (Project Settings > API), use the anon key in the browser and keep service_role only in server code or Edge Functions.',
    })
  }

  return findings
}

export const secretsRule: Rule = {
  id: 'hardcoded-secret',
  description: 'API keys and Supabase service_role keys written in source files.',
  run: (project) => project.files.filter((f) => !isLocalEnvFile(f.path)).flatMap(scanFile),
}
