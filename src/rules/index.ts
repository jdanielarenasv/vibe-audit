import type { Rule } from '../types.js'
import { envFilesRule, publicEnvRule } from './env.js'
import { clientAuthRule, corsRule, nextCveRule } from './frameworks.js'
import { secretsRule } from './secrets.js'
import { policyRule, publicBucketRule, rlsRule, securityDefinerRule } from './supabase.js'

export const rules: Rule[] = [
  secretsRule,
  rlsRule,
  policyRule,
  publicEnvRule,
  envFilesRule,
  nextCveRule,
  securityDefinerRule,
  publicBucketRule,
  clientAuthRule,
  corsRule,
]
