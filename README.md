# vibe-audit

**Find the security holes AI coding tools leave behind, before someone else does.**

Lovable, Bolt, v0, Cursor and Claude Code ship working apps in hours. They also ship the same handful of mistakes over and over: a `service_role` key in the frontend, a Supabase table with Row Level Security turned off, an OpenAI key behind a `VITE_` prefix, a policy that says `using (true)`. `vibe-audit` checks for those in seconds.

![vibe-audit output on a sample Lovable-style app](demo.png)

It runs on your machine, reads your files and never sends your code anywhere. No account, no config.

## Run it

```bash
npx github:jdanielarenasv/vibe-audit ./my-app
```

Requires Node.js 18 or newer. The first run downloads and builds the tool (a few seconds).

```
Options
  --json             Print findings as JSON
  --md <file>        Also write a Markdown report you can share
  --fail-on <level>  Exit with code 1 at this level or above (default: high)
                     critical | high | medium | low | none
  --rules            List the checks
```

## What it checks

| Severity | Check | What it catches |
|---|---|---|
| Critical | `hardcoded-secret` | OpenAI, Anthropic, Stripe live, Supabase secret, AWS, GitHub, Slack and Resend keys written in source files |
| Critical | `supabase-service-role-key` | A Supabase JWT whose role is `service_role` anywhere outside your local `.env` |
| Critical | `supabase-rls-disabled` | `create table public.x` with no `enable row level security` in any migration |
| High | `supabase-permissive-policy` | Insert, update, delete or all policies with `using (true)` or `with check (true)` |
| High | `public-env-secret` | Secrets behind `NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`, `REACT_APP_`, `PUBLIC_` or `NUXT_PUBLIC_`, which end up in the browser bundle |
| High | `env-file-not-ignored` | A `.env` file with values that `.gitignore` does not cover |
| High / Medium | `nextjs-middleware-bypass` | Next.js versions affected by CVE-2025-29927, rated high when a `middleware.ts` exists |
| Medium | `supabase-security-definer` | `security definer` functions without a fixed `search_path` |
| Low | `supabase-public-bucket` | Storage buckets created as public |
| Low | `client-only-role-check` | `user.role === 'admin'` checks in components, which only hide UI |
| Low | `cors-wildcard` | `Access-Control-Allow-Origin: *` in API routes or Edge Functions |

Every finding says where it is, why it matters in plain words, and how to fix it. Secrets are always masked in the output.

## Use it in CI

```yaml
# .github/workflows/security.yml
name: Security
on: [push, pull_request]
jobs:
  vibe-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: jdanielarenasv/vibe-audit@main
        with:
          fail-on: high
```

## What it does not do

This is a fast first pass for the most common mistakes, not a full security review. It reads files statically: it does not connect to your Supabase project, so tables created from the dashboard are not covered (run Supabase's own Security Advisor for those). A clean report means these checks passed, not that the app is safe.

## Need a hand fixing what it found?

I'm Daniel Arenas, a senior full-stack engineer (React, Next.js, Supabase, AI agents). I fix and harden vibe-coded apps: RLS policies, moving keys to the server, auth that actually checks on the server.

- Portfolio and case studies: [jdanielarenasv.github.io](https://jdanielarenasv.github.io)
- Hire me on Fiverr: [fix bugs in your vibe coded React or Next.js app](https://www.fiverr.com/danielarenas675/fix-bugs-in-your-vibe-coded-react-or-nextjs-app)

## Development

```bash
npm install
npm test          # vitest, with a vulnerable and a clean fixture
npm run build
node dist/cli.js ./some-app
```

Adding a check means adding a `Rule` in `src/rules/` and a case in `test/fixtures.ts`. Pull requests welcome.

## License

MIT
