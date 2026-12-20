import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import type { Project, SourceFile } from './types.js'

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  'dist',
  'build',
  'out',
  '.vercel',
  '.turbo',
  'coverage',
  '.expo',
  '.svelte-kit',
])

const TEXT_EXTENSIONS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.vue', '.svelte', '.astro',
  '.json', '.sql', '.toml', '.yaml', '.yml', '.html', '.md', '.txt', '.example', '.sample',
])

const MAX_BYTES = 1_000_000

function isTextFile(name: string): boolean {
  if (name.startsWith('.env')) return true
  if (name === '.gitignore') return true
  const dot = name.lastIndexOf('.')
  if (dot === -1) return false
  return TEXT_EXTENSIONS.has(name.slice(dot))
}

export function loadProject(root: string): Project {
  const files: SourceFile[] = []
  const otherPaths: string[] = []

  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name)
      const rel = relative(root, full).split(sep).join('/')
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) walk(full)
        continue
      }
      if (!entry.isFile()) continue
      if (!isTextFile(entry.name) || statSync(full).size > MAX_BYTES) {
        otherPaths.push(rel)
        continue
      }
      files.push({ path: rel, content: readFileSync(full, 'utf8') })
    }
  }

  walk(root)
  files.sort((a, b) => a.path.localeCompare(b.path))
  return { root, files, otherPaths }
}

/** 1-based line number of a character offset. */
export function lineOf(content: string, index: number): number {
  let line = 1
  for (let i = 0; i < index && i < content.length; i++) if (content.charCodeAt(i) === 10) line++
  return line
}

/** Shows the start and end of a secret, never the whole value. */
export function mask(value: string): string {
  if (value.length <= 12) return value.slice(0, 3) + '…'
  return `${value.slice(0, 8)}…${value.slice(-4)}`
}
