import { rules } from './rules/index.js'
import { loadProject } from './scan.js'
import { severityOrder, type Finding, type Project } from './types.js'

export function auditProject(project: Project): Finding[] {
  return rules
    .flatMap((r) => r.run(project))
    .sort(
      (a, b) =>
        severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity) ||
        a.file.localeCompare(b.file) ||
        (a.line ?? 0) - (b.line ?? 0),
    )
}

export function audit(root: string): Finding[] {
  return auditProject(loadProject(root))
}
