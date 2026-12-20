import { lineOf } from '../scan.js'
import type { Finding, Rule, SourceFile } from '../types.js'

/** Replaces SQL comments with spaces so offsets (and line numbers) stay valid. */
function stripComments(sql: string): string {
  return sql
    .replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '))
    .replace(/--[^\n]*/g, (m) => ' '.repeat(m.length))
}

const sqlFiles = (files: SourceFile[]) =>
  files.filter((f) => f.path.endsWith('.sql')).map((f) => ({ ...f, content: stripComments(f.content) }))

const name = (raw: string) => raw.replace(/"/g, '').toLowerCase()

const TABLE = /create\s+table\s+(?:if\s+not\s+exists\s+)?((?:"?\w+"?\.)?"?\w+"?)/gi
const ENABLE_RLS = /alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?((?:"?\w+"?\.)?"?\w+"?)\s+enable\s+row\s+level\s+security/gi

export const rlsRule: Rule = {
  id: 'supabase-rls-disabled',
  description: 'Tables in the public schema created without Row Level Security.',
  run(project) {
    const files = sqlFiles(project.files)
    const enabled = new Set<string>()
    for (const f of files) for (const m of f.content.matchAll(ENABLE_RLS)) enabled.add(name(m[1]).replace(/^public\./, ''))

    const findings: Finding[] = []
    for (const f of files) {
      for (const m of f.content.matchAll(TABLE)) {
        const full = name(m[1])
        const [schema, table] = full.includes('.') ? full.split('.') : ['public', full]
        if (schema !== 'public' || enabled.has(table)) continue
        findings.push({
          rule: 'supabase-rls-disabled',
          severity: 'critical',
          title: `Table "${table}" has no Row Level Security`,
          file: f.path,
          line: lineOf(f.content, m.index ?? 0),
          evidence: `create table ${m[1]}`,
          why: 'With RLS off, anyone with your public anon key (it is in your frontend) can read, edit and delete every row of this table through the Supabase API.',
          fix: `Add "alter table public.${table} enable row level security;" in a new migration, then write policies that only let each user reach their own rows.`,
        })
      }
    }
    return findings
  },
}

const POLICY = /create\s+policy\s+(?:"[^"]*"|\w+)\s+on\s+((?:"?\w+"?\.)?"?\w+"?)([\s\S]*?);/gi

export const policyRule: Rule = {
  id: 'supabase-permissive-policy',
  description: 'Write policies that allow everyone, like using (true) on insert, update or delete.',
  run(project) {
    const findings: Finding[] = []
    for (const f of sqlFiles(project.files)) {
      for (const m of f.content.matchAll(POLICY)) {
        const body = m[2].toLowerCase()
        const command = body.match(/\bfor\s+(select|insert|update|delete|all)\b/)?.[1] ?? 'all'
        if (command === 'select') continue
        const open = /using\s*\(\s*true\s*\)/.test(body) || /with\s+check\s*\(\s*true\s*\)/.test(body)
        if (!open) continue
        const table = name(m[1]).replace(/^public\./, '')
        findings.push({
          rule: 'supabase-permissive-policy',
          severity: 'high',
          title: `Policy lets anyone ${command === 'all' ? 'write to' : command + ' on'} "${table}"`,
          file: f.path,
          line: lineOf(f.content, m.index ?? 0),
          evidence: m[0].replace(/\s+/g, ' ').slice(0, 140),
          why: 'A policy with true as its condition has the same effect as no security at all for that operation: any visitor can change other people’s data.',
          fix: 'Limit the policy to the owner, for example "using (auth.uid() = user_id) with check (auth.uid() = user_id)", and add "to authenticated".',
        })
      }
    }
    return findings
  },
}

const FUNCTION = /create\s+(?:or\s+replace\s+)?function\s+((?:"?\w+"?\.)?"?\w+"?)\s*\(([\s\S]*?)(?:\$\w*\$|\bas\s+')/gi

export const securityDefinerRule: Rule = {
  id: 'supabase-security-definer',
  description: 'security definer functions without a fixed search_path.',
  run(project) {
    const findings: Finding[] = []
    for (const f of sqlFiles(project.files)) {
      for (const m of f.content.matchAll(FUNCTION)) {
        const header = m[2].toLowerCase()
        if (!/security\s+definer/.test(header) || /set\s+search_path/.test(header)) continue
        findings.push({
          rule: 'supabase-security-definer',
          severity: 'medium',
          title: `Function ${name(m[1])} runs as owner without a fixed search_path`,
          file: f.path,
          line: lineOf(f.content, m.index ?? 0),
          why: 'security definer functions run with the owner’s rights. Without a fixed search_path, a user can make them call their own objects instead of yours.',
          fix: 'Add "set search_path = \'\'" (and use schema-qualified names) or "set search_path = public" to the function definition.',
        })
      }
    }
    return findings
  },
}

const BUCKET = /insert\s+into\s+storage\.buckets[\s\S]*?;/gi

export const publicBucketRule: Rule = {
  id: 'supabase-public-bucket',
  description: 'Storage buckets created as public.',
  run(project) {
    const findings: Finding[] = []
    for (const f of sqlFiles(project.files)) {
      for (const m of f.content.matchAll(BUCKET)) {
        const stmt = m[0].toLowerCase()
        if (!/\bpublic\b/.test(stmt) || !/\btrue\b/.test(stmt)) continue
        findings.push({
          rule: 'supabase-public-bucket',
          severity: 'low',
          title: 'Public storage bucket',
          file: f.path,
          line: lineOf(f.content, m.index ?? 0),
          evidence: m[0].replace(/\s+/g, ' ').slice(0, 120),
          why: 'Every file in a public bucket can be downloaded by anyone who has or guesses the URL. Fine for logos, risky for IDs, invoices or private photos.',
          fix: 'Keep private files in a private bucket and serve them with signed URLs (createSignedUrl).',
        })
      }
    }
    return findings
  },
}
