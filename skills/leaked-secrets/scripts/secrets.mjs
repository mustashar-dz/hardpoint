#!/usr/bin/env node
// Finds API keys, tokens and passwords in a folder and in its whole git history.
// It never prints a secret: only its kind, a short start, its length and a fingerprint.
import { readFileSync, readdirSync, statSync, existsSync, realpathSync } from 'node:fs'
import { join, relative, basename } from 'node:path'
import { createHash } from 'node:crypto'
import { spawn, spawnSync } from 'node:child_process'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

const HELP = `Usage: secrets.mjs [folder] [--no-history] [--json]

  --no-history   read the current files only
  --json         print the result as data

A line in .hardpointignore holding a fingerprint silences that finding.
Exit code: 0 nothing found, 1 a likely secret, 2 could not run.`

const RULES = [
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z2-7]{16}\b/g],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})/g],
  ['GitLab token', /\bglpat-[\w-]{20,}/g],
  ['Slack token', /\bxox[abeprs]-[A-Za-z0-9-]{20,}/g],
  ['Slack webhook', /https:\/\/hooks\.slack\.com\/services\/T\w+\/B\w+\/\w{16,}/g],
  ['Stripe live key', /\b[sr]k_live_[A-Za-z0-9]{20,}/g],
  ['Anthropic API key', /\bsk-ant-[\w-]{30,}/g],
  ['OpenAI API key', /\bsk-(?:proj|svcacct|admin)-[\w-]{30,}/g],
  ['SendGrid key', /\bSG\.[\w-]{16,}\.[\w-]{30,}/g],
  ['Telegram bot token', /\b\d{8,10}:AA[\w-]{33}(?![\w-])/g],
  ['npm token', /\bnpm_[A-Za-z0-9]{36}\b/g],
  ['PyPI token', /\bpypi-AgEI[\w-]{50,}/g],
  ['Hugging Face token', /\bhf_[A-Za-z0-9]{34}\b/g],
  ['DigitalOcean token', /\bdo[opr]_v1_[a-f0-9]{64}\b/g],
  ['Google API key', /\bAIza[\w-]{35}(?![\w-])/g, 'review'],
  ['Private key', /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/g],
  ['Database URL with password', /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?):\/\/[^\s:@/"'`]*:([^\s@/"'`]{4,})@[^\s"'`]+/g],
  ['JSON web token', /\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{20,}/g, 'review'],
  ['Password or key in code', /(?:passw(?:or)?d|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)["'\]]*\s*(?:=>|[:=,])\s*["']([^"'\s]{10,})["']/gi, 'review'],
]
const FAKE = /example|placeholder|change[-_ ]?me|your[-_ ]|dummy|sample|xxxx|\*{3}|<[^>]+>|\$\{|\{\{|process\.env|getenv|localhost_password|(.)\1{7}/i
const SKIP_DIR = new Set(['.git', 'node_modules', 'vendor', '.venv', 'venv', '__pycache__', '.next', '.cache'])
const MAX = 3 * 1024 * 1024

const entropy = s => {
  const n = {}
  for (const c of s) n[c] = (n[c] || 0) + 1
  return -Object.values(n).reduce((a, k) => a + (k / s.length) * Math.log2(k / s.length), 0)
}

export function findIn(text) {
  const out = []
  const taken = new Set()
  for (const [kind, re, level = 'strong'] of RULES) {
    for (const m of text.matchAll(re)) {
      const value = m[1] || m[0]
      if (taken.has(value) || FAKE.test(value)) continue
      let k = kind, l = level
      if (kind === 'Password or key in code' && entropy(value) < 3) continue
      if (kind === 'JSON web token') {
        try {
          if (JSON.parse(Buffer.from(value.split('.')[1], 'base64url')).role === 'service_role') { k = 'Supabase service role key'; l = 'strong' }
        } catch {}
      }
      if (kind !== 'Private key') taken.add(value)
      out.push({ kind: k, level: l, value })
    }
  }
  // The generic rule may also match a value that a precise rule already named.
  return out
}

const fingerprint = (kind, value, place) =>
  createHash('sha256').update(kind === 'Private key' ? `${value}|${place}` : value).digest('hex').slice(0, 12)
const mask = (kind, v) =>
  kind === 'Private key' ? 'key block' : /password|Password/.test(kind) ? `hidden, ${v.length} characters` : `${v.slice(0, 4)}…, ${v.length} characters`

function* walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.isDirectory()) { if (!SKIP_DIR.has(e.name)) yield* walk(join(dir, e.name)) }
    else if (e.isFile()) yield join(dir, e.name)
  }
}
const git = (root, ...a) => spawnSync('git', ['-C', root, ...a], { encoding: 'utf8', maxBuffer: 1 << 28 })

export async function scan(root, { history = true } = {}) {
  if (!existsSync(root) || !statSync(root).isDirectory()) throw new Error(`${root} is not a folder`)
  const isGit = git(root, 'rev-parse', '--is-inside-work-tree').stdout?.trim() === 'true'
  const files = isGit
    ? [...new Set(git(root, 'ls-files', '-co', '--exclude-standard', '-z').stdout.split('\0').filter(Boolean))].map(f => join(root, f))
    : [...walk(root)]
  const found = new Map()
  const unread = []
  const add = (hit, place, extra) => {
    const id = fingerprint(hit.kind, hit.value, place.file)
    if (!found.has(id)) found.set(id, { fingerprint: id, kind: hit.kind, level: hit.level, shown: mask(hit.kind, hit.value), now: [], commits: [] })
    const f = found.get(id)
    if (extra) { if (!f.commits.some(c => c.id === extra.id && c.file === place.file)) f.commits.push({ ...extra, file: place.file }) }
    else f.now.push(`${place.file}:${place.line}`)
  }
  for (const f of files) {
    let s
    try { s = statSync(f) } catch { continue }
    if (!s.isFile()) continue
    const name = relative(root, f)
    if (s.size > MAX) { unread.push(name); continue }
    const buf = readFileSync(f)
    if (buf.subarray(0, 8000).includes(0)) continue
    buf.toString('utf8').split('\n').forEach((line, i) => { for (const h of findIn(line)) add(h, { file: name, line: i + 1 }) })
  }
  let commits = 0
  if (isGit && history) {
    const p = spawn('git', ['-C', root, 'log', '--all', '-p', '-U0', '--no-color', '--no-ext-diff', '--no-textconv', '--relative', '--format=%x01%H %cs'], { stdio: ['ignore', 'pipe', 'ignore'] })
    let commit, file, header = false
    for await (const line of createInterface({ input: p.stdout, crlfDelay: Infinity })) {
      if (line[0] === '\x01') { const [id, date] = line.slice(1).split(' '); commit = { id: id.slice(0, 10), date }; commits++ }
      else if (line.startsWith('diff --git')) header = true
      else if (header && line.startsWith('+++ ')) file = line.slice(4).replace(/^"?b\//, '')
      else if (line.startsWith('@@')) header = false
      else if (!header && line[0] === '+' && line.length < 20000) for (const h of findIn(line.slice(1))) add(h, { file }, commit)
    }
  }
  const ignoreFile = join(root, '.hardpointignore')
  const ignored = new Set(existsSync(ignoreFile) ? readFileSync(ignoreFile, 'utf8').split(/\s+/) : [])
  const list = [...found.values()].filter(f => !ignored.has(f.fingerprint))
  for (const f of list) {
    f.onRemote = f.commits.some(c => git(root, 'branch', '-r', '--contains', c.id).stdout?.trim())
    f.commits.reverse()
  }
  list.sort((a, b) => (a.level === 'strong' ? 0 : 1) - (b.level === 'strong' ? 0 : 1))
  return { folder: basename(realpathSync(root)), git: isGit, files: files.length, commits, unread, silenced: found.size - list.length, findings: list }
}

export function format(o) {
  const strong = o.findings.filter(f => f.level === 'strong').length
  const L = [`${o.folder}: ${strong} likely secrets, ${o.findings.length - strong} to review (${o.files} files, ${o.commits} commits)`]
  for (const f of o.findings) {
    L.push('', `  ${f.level === 'strong' ? 'SECRET' : 'review'}  ${f.kind}  (${f.shown})  ${f.fingerprint}`)
    if (f.now.length) L.push(`          in files now: ${f.now.slice(0, 5).join(', ')}${f.now.length > 5 ? ` and ${f.now.length - 5} more` : ''}`)
    else L.push('          not in the files now, still in the git history')
    if (f.commits.length) L.push(`          first commit: ${f.commits[0].id} on ${f.commits[0].date}, ${f.commits[0].file}`)
    if (f.onRemote) L.push('          on a remote branch: treat it as public and revoke it first')
  }
  L.push('')
  if (!o.git) L.push('This folder is not a git repository, so no history was read.')
  if (o.unread.length) L.push(`Not read, over 3 MB: ${o.unread.join(', ')}`)
  L.push('Files ignored by git and binary files were not read. A key with an unusual shape can be missed.')
  return L.join('\n')
}

export async function main(argv) {
  if (argv.includes('--help')) { console.log(HELP); return 0 }
  const o = await scan(argv.find(a => !a.startsWith('--')) || '.', { history: !argv.includes('--no-history') })
  console.log(argv.includes('--json') ? JSON.stringify(o, null, 2) : format(o))
  return o.findings.some(f => f.level === 'strong') ? 1 : 0
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2)).then(c => { process.exitCode = c }, e => { console.error(`Could not run: ${e.message}`); process.exitCode = 2 })
