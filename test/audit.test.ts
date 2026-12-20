import { describe, expect, it } from 'vitest'
import { audit } from '../src/audit.js'
import { nextMiddlewareVulnerable, parseVersion } from '../src/rules/frameworks.js'
import { mask } from '../src/scan.js'
import { safeApp, vulnerableApp, writeProject } from './fixtures.js'

const byRule = (root: string) => {
  const findings = audit(root)
  const rules = new Map<string, typeof findings>()
  for (const f of findings) rules.set(f.rule, [...(rules.get(f.rule) ?? []), f])
  return { findings, rules }
}

describe('vulnerable app', () => {
  const { findings, rules } = byRule(writeProject(vulnerableApp()))

  it('finds the hardcoded service_role key in source, not in the ignored-or-not .env', () => {
    const hits = rules.get('supabase-service-role-key') ?? []
    expect(hits).toHaveLength(1)
    expect(hits[0]).toMatchObject({ file: 'src/lib/supabase.ts', line: 5, severity: 'critical' })
  })

  it('finds the OpenAI key and never prints it whole', () => {
    const hit = rules.get('hardcoded-secret')?.[0]
    expect(hit?.file).toBe('src/lib/ai.ts')
    expect(hit?.evidence).toContain('…')
    expect(hit?.evidence?.length).toBeLessThan(20)
  })

  it('flags the table without RLS but not the protected one', () => {
    const hits = rules.get('supabase-rls-disabled') ?? []
    expect(hits.map((h) => h.title)).toEqual(['Table "orders" has no Row Level Security'])
    expect(hits[0].line).toBe(8)
  })

  it('flags the update policy that allows everyone', () => {
    expect(rules.get('supabase-permissive-policy')?.[0].title).toBe('Policy lets anyone update on "orders"')
  })

  it('flags secrets exposed with a public prefix and the committed .env', () => {
    expect(rules.get('public-env-secret')?.[0].evidence).toBe('VITE_OPENAI_API_KEY')
    expect(rules.get('env-file-not-ignored')?.[0].file).toBe('.env')
  })

  it('reads the Next.js range and rates the bypass high because middleware exists', () => {
    expect(rules.get('nextjs-middleware-bypass')?.[0].severity).toBe('high')
  })

  it('reports the lower-risk patterns', () => {
    for (const id of ['supabase-security-definer', 'supabase-public-bucket', 'client-only-role-check', 'cors-wildcard']) {
      expect(rules.has(id), id).toBe(true)
    }
  })

  it('sorts critical findings first', () => {
    expect(findings[0].severity).toBe('critical')
    expect(findings.at(-1)?.severity).toBe('low')
  })
})

describe('safe app', () => {
  it('reports nothing', () => {
    expect(audit(writeProject(safeApp()))).toEqual([])
  })
})

describe('helpers', () => {
  it('knows which Next.js versions are affected by CVE-2025-29927', () => {
    const check = (v: string) => nextMiddlewareVulnerable(parseVersion(v)!)
    expect(check('15.1.0')).toBe(true)
    expect(check('15.2.3')).toBe(false)
    expect(check('14.2.24')).toBe(true)
    expect(check('14.2.25')).toBe(false)
    expect(check('13.5.8')).toBe(true)
    expect(check('12.3.5')).toBe(false)
    expect(check('16.0.0')).toBe(false)
  })

  it('masks secrets', () => {
    expect(mask('sk-proj-abcdefghijklmnop1234')).toBe('sk-proj-…1234')
  })
})
