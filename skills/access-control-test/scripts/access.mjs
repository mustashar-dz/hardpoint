#!/usr/bin/env node
// Can one user reach another user's data? Sends the same request as the owner,
// as every other user and with no login, then compares the answers.
import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

const HELP = `Usage: access.mjs <config.json> [--allow-writes] [--owned <host>] [--json]

  --allow-writes   run POST, PUT, PATCH and DELETE checks (local hosts only)
  --owned <host>   confirm you own, or may test, a host that is not local
  --json           print the result as data

Exit code: 0 all blocked, 1 a leak was proved, 2 something could not be decided.`

export const isLocal = h => /^(localhost|127(\.\d+){3}|\[::1\]|.+\.localhost|.+\.test)$/i.test(h)

function fillEnv(value, env) {
  if (typeof value === 'string')
    return value.replace(/\$\{(\w+)\}/g, (_, k) => {
      if (!env[k]) throw new Error(`Environment variable ${k} is not set`)
      return env[k]
    })
  if (Array.isArray(value)) return value.map(v => fillEnv(v, env))
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, fillEnv(v, env)]))
  return value
}

export function readConfig(raw, { env = process.env, owned, allowWrites } = {}) {
  const c = fillEnv(raw, env)
  const base = new URL(c.baseUrl)
  if (!isLocal(base.hostname) && owned !== base.hostname)
    throw new Error(`${base.hostname} is not a local host. If you own it or have written permission, add: --owned ${base.hostname}`)
  if (!c.users || Object.keys(c.users).length < 2) throw new Error('Give at least two users')
  if (!c.checks?.length) throw new Error('Give at least one check')
  for (const k of c.checks) {
    k.method = (k.method || 'GET').toUpperCase()
    k.write = !['GET', 'HEAD'].includes(k.method)
    if (!c.users[k.owner]) throw new Error(`"${k.name}": the owner "${k.owner}" is not in users`)
    if (!k.write && !k.marker) throw new Error(`"${k.name}": add a marker, a text that only the owner's data contains`)
    if (k.write && !(k.verify?.path && k.verify?.marker))
      throw new Error(`"${k.name}": a write check needs verify.path and verify.marker`)
    for (const p of [k.path, k.verify?.path].filter(Boolean))
      if (new URL(p, base).origin !== base.origin) throw new Error(`"${k.name}": ${p} leaves ${base.origin}`)
  }
  return { ...c, base, allowWrites: Boolean(allowWrites) && isLocal(base.hostname) }
}

async function send(base, { path, method = 'GET', body }, user) {
  const headers = { ...(user?.headers || {}) }
  if (body !== undefined && !Object.keys(headers).some(h => h.toLowerCase() === 'content-type'))
    headers['content-type'] = 'application/json'
  const r = await fetch(new URL(path, base), {
    method, headers, redirect: 'manual', signal: AbortSignal.timeout(15000),
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
  })
  return { status: r.status, text: await r.text() }
}

const ok = s => s >= 200 && s < 300

async function runRead(c, k, who, user) {
  const r = await send(c.base, k, user)
  if (r.text.includes(k.marker)) return { verdict: 'leak', status: r.status, why: "the answer contains the owner's marker" }
  if (r.status >= 500) return { verdict: 'unclear', status: r.status, why: 'server error, read the server log' }
  if (ok(r.status) && !k.list) return { verdict: 'unclear', status: r.status, why: 'accepted, but the marker is absent: read the answer by hand' }
  return { verdict: 'blocked', status: r.status }
}

async function runWrite(c, k, who, user) {
  const look = () => send(c.base, k.verify, c.users[k.owner])
  const before = await look()
  if (!before.text.includes(k.verify.marker))
    return { verdict: 'unclear', status: before.status, why: 'the owner cannot see verify.marker before the test: reset the test data' }
  const r = await send(c.base, k, user)
  const after = await look()
  if (!ok(after.status) && ![404, 410].includes(after.status)) return { verdict: 'unclear', status: r.status, why: `the owner's data could not be read afterwards (${after.status})` }
  if (!after.text.includes(k.verify.marker)) return { verdict: 'leak', status: r.status, why: "the owner's data changed" }
  if (ok(r.status)) return { verdict: 'unclear', status: r.status, why: 'accepted, but the data did not change' }
  if (r.status >= 500) return { verdict: 'unclear', status: r.status, why: 'server error, read the server log' }
  return { verdict: 'blocked', status: r.status }
}

export async function run(c) {
  const results = []
  for (const k of c.checks) {
    const row = { name: k.name, request: `${k.method} ${k.path}`, owner: k.owner, tries: [] }
    results.push(row)
    if (k.write && !c.allowWrites) { row.skipped = 'write check: add --allow-writes on a local copy'; continue }
    if (!k.write) {
      const mine = await send(c.base, k, c.users[k.owner])
      if (!ok(mine.status) || !mine.text.includes(k.marker)) {
        row.tries.push({ as: k.owner, verdict: 'unclear', status: mine.status, why: 'the owner does not get the marker: check the login, path or marker' })
        continue
      }
    }
    const others = Object.entries(c.users).filter(([n]) => n !== k.owner && !(k.allow || []).includes(n))
    // No login goes first: once a write has succeeded, the marker is gone for the users after it.
    for (const [who, user] of [['(no login)', null], ...others])
      row.tries.push({ as: who, ...(await (k.write ? runWrite : runRead)(c, k, who, user)) })
  }
  const all = results.flatMap(r => r.tries)
  const count = v => all.filter(t => t.verdict === v).length
  return { target: c.base.origin, leaks: count('leak'), unclear: count('unclear'), blocked: count('blocked'), skipped: results.filter(r => r.skipped).length, results }
}

export function format(o) {
  const label = { leak: 'LEAK   ', unclear: 'UNCLEAR', blocked: 'blocked' }
  const lines = [`${o.target}: ${o.leaks} leaks, ${o.unclear} unclear, ${o.blocked} blocked, ${o.skipped} skipped`]
  for (const r of o.results) {
    lines.push('', `${r.name}  [${r.request}]  owner: ${r.owner}`)
    if (r.skipped) lines.push(`  skipped  ${r.skipped}`)
    for (const t of r.tries) lines.push(`  ${label[t.verdict]}  as ${t.as}: ${t.status}${t.why ? `, ${t.why}` : ''}`)
  }
  lines.push('', 'Only the requests in the config were tested.')
  return lines.join('\n')
}

export async function main(argv) {
  const file = argv.find((a, i) => !a.startsWith('--') && argv[i - 1] !== '--owned')
  if (!file || argv.includes('--help')) { console.log(HELP); return file ? 0 : 2 }
  const owned = argv.includes('--owned') ? argv[argv.indexOf('--owned') + 1] : undefined
  const c = readConfig(JSON.parse(readFileSync(file, 'utf8')), { owned, allowWrites: argv.includes('--allow-writes') })
  const o = await run(c)
  console.log(argv.includes('--json') ? JSON.stringify(o, null, 2) : format(o))
  return o.leaks ? 1 : o.unclear || o.skipped ? 2 : 0
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2)).then(c => { process.exitCode = c }, e => { console.error(`Could not run: ${e.cause?.message || e.message}`); process.exitCode = 2 })
