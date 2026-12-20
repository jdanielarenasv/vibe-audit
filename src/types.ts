export type Severity = 'critical' | 'high' | 'medium' | 'low'

export const severityOrder: Severity[] = ['critical', 'high', 'medium', 'low']

export interface Finding {
  rule: string
  severity: Severity
  title: string
  file: string
  line?: number
  evidence?: string
  why: string
  fix: string
}

export interface SourceFile {
  /** Path relative to the scanned root, with forward slashes. */
  path: string
  content: string
}

export interface Project {
  root: string
  files: SourceFile[]
  /** Paths (relative) that exist but were not read, e.g. binary or too large. */
  otherPaths: string[]
}

export interface Rule {
  id: string
  description: string
  run(project: Project): Finding[]
}
