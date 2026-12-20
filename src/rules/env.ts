import { lineOf } from '../scan.js'
import type { Finding, Rule } from '../types.js'
import { isLocalEnvFile } from './secrets.js'

const PUBLIC_PREFIX = '(?:NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_)'
const SENSITIVE = '(?:[A-Z0-9_]*?(?:SERVICE_ROLE|SECRET|PRIVATE_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY|CLAUDE_API_KEY|GEMINI_API_KEY|STRIPE_SECRET|RESEND_API_KEY|SENDGRID_API_KEY|DATABASE_URL|DB_PASSWORD)[A-Z0-9_]*)'
const PUBLIC_SECRET = new RegExp(`\\b${PUBLIC_PREFIX}${SENSITIVE}\\b`, 'g')

export const publicEnvRule: Rule = {
  id: 'public-env-secret',
  description: 'Secrets stored in variables that the framework ships to the browser.',
  run(project) {
    const seen = new Set<string>()
    const findings: Finding[] = []
    for (const file of project.files) {
      for (const m of file.content.matchAll(PUBLIC_SECRET)) {
        const key = `${file.path}:${m[0]}`
        if (seen.has(key)) continue
        seen.add(key)
        findings.push({
          rule: 'public-env-secret',
          severity: 'high',
          title: `${m[0]} is exposed to the browser`,
          file: file.path,
          line: lineOf(file.content, m.index ?? 0),
          evidence: m[0],
          why: 'Variables with a NEXT_PUBLIC_, VITE_, EXPO_PUBLIC_ or REACT_APP_ prefix are copied into the JavaScript bundle, so every visitor can read them.',
          fix: 'Rename it without the public prefix and use it only on the server (API route, server action or Edge Function). Rotate the value if it was ever deployed.',
        })
      }
    }
    return findings
  },
}

function ignoredByGitignore(gitignore: string | undefined, name: string): boolean {
  if (!gitignore) return false
  const lines = gitignore.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))
  let ignored = false
  for (const raw of lines) {
    const negate = raw.startsWith('!')
    const pattern = raw.replace(/^!/, '').replace(/^\//, '')
    const re = new RegExp('^' + pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*') + '$')
    if (re.test(name)) ignored = !negate
  }
  return ignored
}

export const envFilesRule: Rule = {
  id: 'env-file-not-ignored',
  description: '.env files with real values that git would commit.',
  run(project) {
    const gitignore = project.files.find((f) => f.path === '.gitignore')?.content
    return project.files
      .filter((f) => isLocalEnvFile(f.path) && !f.path.includes('/'))
      .filter((f) => /=\s*\S+/.test(f.content))
      .filter((f) => !ignoredByGitignore(gitignore, f.path))
      .map<Finding>((f) => ({
        rule: 'env-file-not-ignored',
        severity: 'high',
        title: `${f.path} is not in .gitignore`,
        file: f.path,
        why: 'Your real keys and passwords will be pushed to GitHub with the next commit, and stay in the history even if you delete the file later.',
        fix: `Add ${f.path} (or .env*) to .gitignore, run "git rm --cached ${f.path}" if it was already committed, and rotate every value in it.`,
      }))
  },
}
