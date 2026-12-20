import { mkdirSync, mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'

// Fake secrets are assembled at runtime so no real-looking key is committed to the repo.
const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString('base64url')
export const fakeJwt = (role: string) =>
  `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', ref: 'demoproject', role, iat: 1700000000 })}.${'s'.repeat(43)}`
const fakeOpenAI = ['sk', 'proj', 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8'].join('-')

export function writeProject(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'vibe-audit-'))
  for (const [path, content] of Object.entries(files)) {
    const full = join(root, path)
    mkdirSync(dirname(full), { recursive: true })
    writeFileSync(full, content)
  }
  return root
}

export const vulnerableApp = (): Record<string, string> => ({
  '.gitignore': 'node_modules\ndist\n',
  '.env': `VITE_SUPABASE_URL=https://demoproject.supabase.co\nSUPABASE_SERVICE_ROLE_KEY=${fakeJwt('service_role')}\n`,
  'package.json': JSON.stringify({ name: 'demo', dependencies: { next: '^15.1.0', '@supabase/supabase-js': '^2.45.0' } }, null, 2),
  'middleware.ts': "export function middleware() {\n  // checks the session cookie\n}\n",
  'src/lib/supabase.ts': `import { createClient } from '@supabase/supabase-js'\n\nexport const admin = createClient(\n  'https://demoproject.supabase.co',\n  '${fakeJwt('service_role')}',\n)\n`,
  'src/lib/ai.ts': `const key = import.meta.env.VITE_OPENAI_API_KEY\nconst fallback = '${fakeOpenAI}'\nexport const apiKey = key ?? fallback\n`,
  'src/pages/Admin.tsx': "export function Admin({ user }) {\n  if (user.role === 'admin') return <Panel />\n  return null\n}\n",
  'supabase/migrations/20260101000000_init.sql': `-- profiles are protected
create table public.profiles (
  id uuid primary key references auth.users,
  full_name text
);
alter table public.profiles enable row level security;

create table public.orders (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  total numeric not null
);

create policy "anyone can update orders" on public.orders
  for update using (true);

create function public.make_admin(uid uuid) returns void
language plpgsql security definer as $$
begin
  update public.profiles set full_name = 'admin' where id = uid;
end;
$$;

insert into storage.buckets (id, name, public) values ('invoices', 'invoices', true);
`,
  'supabase/functions/send/index.ts': "const headers = { 'Access-Control-Allow-Origin': '*' }\nDeno.serve(() => new Response('ok', { headers }))\n",
})

export const safeApp = (): Record<string, string> => ({
  '.gitignore': 'node_modules\n.env*\n!.env.example\n',
  '.env': `SUPABASE_SERVICE_ROLE_KEY=${fakeJwt('service_role')}\n`,
  '.env.example': 'NEXT_PUBLIC_SUPABASE_URL=\nNEXT_PUBLIC_SUPABASE_ANON_KEY=\nSUPABASE_SERVICE_ROLE_KEY=\n',
  'package.json': JSON.stringify({ name: 'safe', dependencies: { next: '15.2.3' } }),
  'src/lib/supabase.ts': `export const anon = '${fakeJwt('anon')}'\nconst url = process.env.NEXT_PUBLIC_SUPABASE_URL\n`,
  'supabase/migrations/001.sql': `create table public.notes (id uuid primary key, user_id uuid not null);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "public read" on public.notes for select using (true);
create function public.helper() returns int language sql security definer set search_path = '' as $$ select 1 $$;
create table private.audit_log (id bigint);
`,
})
