#!/usr/bin/env node
// Does this backup work? Restores it into a temporary folder, away from the site, and looks at what came out.
import { createReadStream, existsSync, lstatSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, copyFileSync } from 'node:fs'
import { join, relative, basename, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { createHash } from 'node:crypto'
import { spawnSync } from 'node:child_process'
import { createGunzip } from 'node:zlib'
import { createInterface } from 'node:readline'
import { fileURLToPath } from 'node:url'

const HELP = `Usage: restore.mjs <backup> [--live <folder>] [--require <path>]... [--max-age-days <n>] [--keep] [--json]

  <backup>              .zip .tar .tar.gz .tgz .sql .sql.gz .db .sqlite .sqlite3
  --live <folder>       compare the restored files with the site as it is now
  --require <path>      a file, folder or table that must be in the backup
  --max-age-days <n>    fail when the backup is older than this
  --keep                keep the temporary folder and print where it is
  --json                print the result as data

Exit code: 0 it works, 1 it fails, 2 it looks complete but was not fully restored.`

const run = (cmd, args) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', maxBuffer: 1 << 28 })
  if (r.error) throw new Error(`${cmd} is not available: ${r.error.code}`)
  return r
}
function files(dir) {
  const out = []
  const go = d => { for (const e of readdirSync(d, { withFileTypes: true })) { const p = join(d, e.name); e.isDirectory() ? go(p) : e.isFile() && out.push(relative(dir, p).split(sep).join('/')) } }
  go(dir)
  return out
}
const hash = f => createHash('sha256').update(readFileSync(f)).digest('hex')

function restoreArchive(file, dir, o) {
  const zip = /\.zip$/i.test(file)
  const list = zip ? run('unzip', ['-Z1', file]) : run('tar', ['-tf', file])
  if (list.status !== 0) { o.problems.push('The archive is damaged: its list of files cannot be read'); return null }
  const names = list.stdout.split('\n').filter(Boolean)
  if (names.some(n => /^(?:[/\\]|[A-Za-z]:)/.test(n) || n.split(/[/\\]/).includes('..'))) { o.problems.push('The archive writes outside its folder. It was not opened'); return null }
  if (zip && run('unzip', ['-tqq', file]).status !== 0) { o.problems.push('The archive is damaged: at least one file fails its check'); return null }
  const x = zip ? run('unzip', ['-qq', '-o', file, '-d', dir]) : run('tar', ['-xf', file, '-C', dir])
  if (x.status !== 0) { o.problems.push(`The archive could not be fully extracted: ${x.stderr.trim().split('\n')[0]}`); return null }
  // A backup is often wrapped in one folder. Look inside it.
  const top = readdirSync(dir)
  return top.length === 1 && lstatSync(join(dir, top[0])).isDirectory() ? join(dir, top[0]) : dir
}

async function readSql(file, gz, o) {
  const tables = new Set()
  let inserts = 0, last = '', kind = ''
  const raw = createReadStream(file)
  const input = gz ? raw.pipe(createGunzip()) : raw
  try {
    await new Promise((done, fail) => {
      raw.on('error', fail)
      input.on('error', fail)
      const rl = createInterface({ input, crlfDelay: Infinity })
      rl.on('line', l => {
        const t = /^\s*CREATE TABLE (?:IF NOT EXISTS )?["`]?(?:[\w-]+["`]?\.["`]?)?([\w-]+)/i.exec(l)
        if (t) tables.add(t[1])
        if (/^\s*(?:INSERT INTO|COPY .* FROM stdin)/i.test(l)) inserts++
        if (!kind) kind = /^-- (MySQL|MariaDB) dump/i.exec(l)?.[1] || (/^-- PostgreSQL database dump/.test(l) ? 'PostgreSQL' : '')
        if (l.trim() && !/^\\unrestrict/.test(l)) { if (l.trim() !== '--') last = l }
      })
      rl.on('close', done)
    })
  } catch (e) { o.problems.push(`The dump cannot be read to its end: ${e.message}`) }
  o.tables = [...tables]
  o.facts.push(`${tables.size} tables, ${inserts} blocks of data${kind ? `, made by ${kind}` : ''}`)
  if (!tables.size) o.problems.push('No table in the dump')
  else if (!inserts) o.problems.push('Tables without any data')
  const ended = /^-- Dump completed|^-- PostgreSQL database dump complete/i.test(last)
  if (kind && !ended) o.problems.push('The dump stops before its normal last line: it was cut')
  if (!kind) o.notes.push('Unknown dump tool: its end could not be checked')
  o.notes.push('The dump was read, not loaded into a database. Load it into a temporary one to be sure')
}

async function openSqlite(file, dir, o) {
  // Work on a copy, so the backup itself is never touched.
  const copy = join(dir, 'copy.db')
  copyFileSync(file, copy)
  let ask
  try {
    const { DatabaseSync } = await import('node:sqlite')
    const db = new DatabaseSync(copy)
    ask = q => db.prepare(q).all().map(r => Object.values(r)[0])
  } catch (e) {
    if (e.code !== 'ERR_UNKNOWN_BUILTIN_MODULE') { o.problems.push(`The database does not open: ${e.message}`); return }
    ask = q => { const r = run('sqlite3', [copy, q]); if (r.status !== 0) throw new Error(r.stderr.trim()); return r.stdout.split('\n').filter(Boolean) }
  }
  try {
    const state = ask('PRAGMA integrity_check')
    if (state[0] !== 'ok') { o.problems.push(`The database is damaged: ${state[0]}`); return }
    o.tables = ask("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
    const rows = o.tables.map(t => [t, Number(ask(`SELECT count(*) FROM "${t.replaceAll('"', '""')}"`)[0])])
    o.facts.push(`${rows.length} tables: ${rows.slice(0, 12).map(([t, n]) => `${t} ${n} rows`).join(', ')}`)
    if (!rows.length) o.problems.push('No table in the database')
    else if (rows.every(([, n]) => !n)) o.problems.push('Every table is empty')
    o.restored = true
  } catch (e) { o.problems.push(`The database does not open: ${e.message}`) }
}

export async function test(file, { live, require = [], maxAge, keep } = {}) {
  if (!existsSync(file) || !statSync(file).isFile()) throw new Error(`${file} is not a file`)
  if (live && !existsSync(live)) throw new Error(`${live} does not exist`)
  const s = statSync(file)
  const age = (Date.now() - s.mtimeMs) / 864e5
  const o = { backup: basename(file), restored: false, facts: [`${(s.size / 1048576).toFixed(1)} MB, file dated ${s.mtime.toISOString().slice(0, 10)}`], problems: [], notes: [], tables: [] }
  if (maxAge !== undefined && age > maxAge) o.problems.push(`The file is ${Math.floor(age)} days old, more than ${maxAge}`)
  if (!s.size) { o.problems.push('The file is empty'); return { ...o, verdict: 'FAILS' } }
  const dir = mkdtempSync(join(tmpdir(), 'hardpoint-restore-'))
  try {
    let have = []
    if (/\.(?:zip|tar|tar\.gz|tgz)$/i.test(file)) {
      const root = restoreArchive(file, dir, o)
      if (root) {
        o.restored = true
        have = files(root)
        o.facts.push(`${have.length} files came out`)
        if (!have.length) o.problems.push('The archive holds no file')
        const empty = have.filter(f => /\.(?:sql|db|sqlite3?|gz)$/i.test(f) && !statSync(join(root, f)).size)
        if (empty.length) o.problems.push(`Empty database file: ${empty.join(', ')}`)
        if (have.some(f => /\.sql(?:\.gz)?$/i.test(f))) o.notes.push('There is a database dump inside: extract it and test it on its own')
        else o.notes.push('No database dump inside. If the site has a database, where is its backup?')
        if (live) {
          const now = files(live).filter(f => !/^(?:\.git|node_modules)\//.test(f))
          const set = new Set(have)
          const missing = now.filter(f => !set.has(f))
          const changed = now.filter(f => set.has(f) && hash(join(live, f)) !== hash(join(root, f)))
          o.facts.push(`Compared with the site: ${now.length - missing.length - changed.length} same, ${changed.length} changed, ${missing.length} missing from the backup`)
          o.missing = missing
          if (now.length && missing.length / now.length > 0.1) o.problems.push(`${missing.length} of ${now.length} files of the site are missing, for example ${missing.slice(0, 3).join(', ')}`)
          else if (missing.length) o.notes.push(`Missing, perhaps newer than the backup: ${missing.slice(0, 5).join(', ')}`)
        }
        if (keep) o.kept = root
      }
    } else if (/\.sql(?:\.gz)?$/i.test(file)) await readSql(file, /\.gz$/i.test(file), o)
    else if (/\.(?:db|sqlite3?)$/i.test(file)) await openSqlite(file, dir, o)
    else throw new Error('This kind of file is not supported')
    for (const r of require) {
      const w = r.replace(/\/$/, '')
      if (!have.some(f => f === w || f.startsWith(`${w}/`)) && !o.tables.includes(w)) o.problems.push(`Required but not found: ${r}`)
    }
  } finally { if (!o.kept) rmSync(dir, { recursive: true, force: true }) }
  o.verdict = o.problems.length ? 'FAILS' : o.restored ? 'WORKS' : 'LOOKS COMPLETE, NOT RESTORED'
  return o
}

export const format = o => [`${o.backup}: ${o.verdict}`, '', ...o.facts.map(t => `  ${t}`), ...o.problems.map(t => `  Problem: ${t}`), ...o.notes.map(t => `  Note: ${t}`), ...(o.kept ? [`  Kept in ${o.kept}`] : [])].join('\n')

export async function main(argv) {
  const valued = ['--live', '--require', '--max-age-days']
  const file = argv.find((a, i) => !a.startsWith('--') && !valued.includes(argv[i - 1]))
  if (!file || argv.includes('--help')) { console.log(HELP); return file ? 0 : 2 }
  const all = k => argv.flatMap((a, i) => (a === k ? [argv[i + 1]] : []))
  const age = all('--max-age-days')[0]
  if (age !== undefined && !(Number(age) >= 0)) throw new Error('--max-age-days needs a number')
  const o = await test(file, { live: all('--live')[0], require: all('--require'), maxAge: age === undefined ? undefined : Number(age), keep: argv.includes('--keep') })
  console.log(argv.includes('--json') ? JSON.stringify(o, null, 2) : format(o))
  return o.verdict === 'WORKS' ? 0 : o.verdict === 'FAILS' ? 1 : 2
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2)).then(c => { process.exitCode = c }, e => { console.error(`Could not run: ${e.message}`); process.exitCode = 2 })
