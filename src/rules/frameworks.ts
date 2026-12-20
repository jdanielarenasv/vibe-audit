import { lineOf } from '../scan.js'
import type { Finding, Rule } from '../types.js'

type Version = [number, number, number]

export function parseVersion(spec: string): Version | undefined {
  const m = spec.match(/(\d+)\.(\d+)\.(\d+)/) ?? spec.match(/(\d+)\.(\d+)/)
  if (!m) return undefined
  return [Number(m[1]), Number(m[2]), Number(m[3] ?? 0)]
}

const lt = (a: Version, b: Version) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2]

/** CVE-2025-29927: middleware authorization bypass. Fixed in 12.3.5, 13.5.9, 14.2.25 and 15.2.3. */
export function nextMiddlewareVulnerable(v: Version): boolean {
  const fixed: Record<number, Version> = { 12: [12, 3, 5], 13: [13, 5, 9], 14: [14, 2, 25], 15: [15, 2, 3] }
  if (v[0] < 11 || v[0] > 15) return false
  if (v[0] === 11) return v[1] >= 1 && (v[1] > 1 || v[2] >= 4)
  return lt(v, fixed[v[0]]) < 0
}

export const nextCveRule: Rule = {
  id: 'nextjs-middleware-bypass',
  description: 'Next.js versions affected by CVE-2025-29927 (middleware bypass).',
  run(project) {
    const findings: Finding[] = []
    const hasMiddleware = project.files.some((f) => /(^|\/)(src\/)?middleware\.(ts|js)$/.test(f.path))
    for (const pkg of project.files.filter((f) => f.path.endsWith('package.json') && !f.path.includes('node_modules'))) {
      let json: { dependencies?: Record<string, string>; devDependencies?: Record<string, string> }
      try {
        json = JSON.parse(pkg.content)
      } catch {
        continue
      }
      const declared = json.dependencies?.next ?? json.devDependencies?.next
      if (!declared) continue
      // The lockfile has the version that is really installed; package.json only has a range.
      const dir = pkg.path.includes('/') ? pkg.path.slice(0, pkg.path.lastIndexOf('/') + 1) : ''
      const lock = project.files.find((f) => f.path === `${dir}package-lock.json`)
      let spec = declared
      if (lock) {
        try {
          const locked = JSON.parse(lock.content).packages?.['node_modules/next']?.version
          if (typeof locked === 'string') spec = locked
        } catch {
          /* keep the declared range */
        }
      }
      const v = parseVersion(spec)
      if (!v || !nextMiddlewareVulnerable(v)) continue
      findings.push({
        rule: 'nextjs-middleware-bypass',
        severity: hasMiddleware ? 'high' : 'medium',
        title: `Next.js ${spec} can skip your middleware (CVE-2025-29927)`,
        file: pkg.path,
        line: lineOf(pkg.content, pkg.content.indexOf('"next"')),
        evidence: spec === declared ? `"next": "${declared}"` : `"next": "${declared}" (installed ${spec})`,
        why: hasMiddleware
          ? 'An attacker can send a special header that makes Next.js skip middleware.ts, so any login or role check done there stops working.'
          : 'This version lets requests skip middleware. You have no middleware today, but adding auth there later would be unsafe.',
        fix: 'Upgrade Next.js to 15.2.3, 14.2.25, 13.5.9 or newer, and also check the user on the server inside each page, route handler or server action.',
      })
    }
    return findings
  },
}

const CLIENT_ROLE_CHECK = /\b(?:user|profile|session\??\.user)\??\.(?:role|is_admin|isAdmin)\s*===?\s*['"]?(?:admin|true)['"]?/g

export const clientAuthRule: Rule = {
  id: 'client-only-role-check',
  description: 'Admin checks inside browser components, which users can bypass.',
  run(project) {
    const findings: Finding[] = []
    for (const f of project.files) {
      if (!/\.(tsx|jsx|vue|svelte)$/.test(f.path)) continue
      const isServer = /^\s*['"]use server['"]/m.test(f.content) || /(^|\/)(api|server)\//.test(f.path)
      if (isServer) continue
      const m = CLIENT_ROLE_CHECK.exec(f.content)
      CLIENT_ROLE_CHECK.lastIndex = 0
      if (!m) continue
      findings.push({
        rule: 'client-only-role-check',
        severity: 'low',
        title: 'Admin check in a browser component',
        file: f.path,
        line: lineOf(f.content, m.index),
        evidence: m[0],
        why: 'Hiding admin buttons in the UI is fine, but users can call your API or Supabase directly. If this is the only check, anyone can act as admin.',
        fix: 'Enforce the same rule on the server: RLS policies, a server action or an API route that verifies the role from the session.',
      })
    }
    return findings
  },
}

export const corsRule: Rule = {
  id: 'cors-wildcard',
  description: 'APIs and Edge Functions that accept requests from any website.',
  run(project) {
    const findings: Finding[] = []
    const re = /['"]?Access-Control-Allow-Origin['"]?\s*[:,]\s*['"]\*['"]/i
    for (const f of project.files) {
      if (!/\.(ts|js|mjs)$/.test(f.path)) continue
      const m = re.exec(f.content)
      if (!m) continue
      findings.push({
        rule: 'cors-wildcard',
        severity: 'low',
        title: 'CORS allows any website',
        file: f.path,
        line: lineOf(f.content, m.index),
        evidence: m[0],
        why: 'Any site can call this endpoint from a visitor’s browser. It matters when the endpoint uses cookies or performs actions with the visitor’s session.',
        fix: 'Allow only your own domains, for example by checking the Origin header against a list.',
      })
    }
    return findings
  },
}
