import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { lab } from '../lab/server.mjs'
import { readConfig, run } from '../skills/access-control-test/scripts/access.mjs'
import { check } from '../skills/website-security-check/scripts/website.mjs'

const raw = () => JSON.parse(readFileSync(new URL('../lab/access.json', import.meta.url)))
async function withLab(fixed, fn) {
  const s = lab({ fixed })
  await new Promise(r => s.listen(0, '127.0.0.1', r))
  try { return await fn(`http://127.0.0.1:${s.address().port}`) } finally { s.closeAllConnections(); s.close() }
}
const tries = (o, name) => Object.fromEntries(o.results.find(r => r.name === name).tries.map(t => [t.as, t.verdict]))

test('access: proves the three planted leaks', () => withLab(false, async baseUrl => {
  const o = await run(readConfig({ ...raw(), baseUrl }, { allowWrites: true }))
  assert.deepEqual(tries(o, 'Read an order'), { bob: 'leak', '(no login)': 'blocked' })
  assert.deepEqual(tries(o, 'List orders'), { bob: 'blocked', admin: 'blocked', '(no login)': 'blocked' })
  assert.deepEqual(tries(o, 'Open an invoice'), { bob: 'leak', admin: 'leak', '(no login)': 'leak' })
  assert.equal(tries(o, 'Change an order').alice, 'leak')
}))
test('access: the fixed app is clean', () => withLab(true, async baseUrl => {
  const o = await run(readConfig({ ...raw(), baseUrl }, { allowWrites: true }))
  assert.equal(o.leaks, 0); assert.equal(o.unclear, 0); assert.equal(o.skipped, 0)
}))
test('access: writes are skipped unless allowed', () => withLab(false, async baseUrl => {
  const o = await run(readConfig({ ...raw(), baseUrl }))
  assert.equal(o.skipped, 1)
}))
test('access: a wrong marker is never reported as safe', () => withLab(true, async baseUrl => {
  const c = raw(); c.checks = [{ ...c.checks[0], marker: 'NOT-THERE' }]
  const o = await run(readConfig({ ...c, baseUrl }))
  assert.equal(o.unclear, 1); assert.equal(o.blocked, 0)
}))
test('access: guards', () => {
  assert.throws(() => readConfig({ ...raw(), baseUrl: 'https://example.com' }), /--owned example\.com/)
  assert.throws(() => readConfig({ ...raw(), baseUrl: 'https://localhost.example.com' }), /--owned/)
  assert.equal(readConfig({ ...raw(), baseUrl: 'https://example.com' }, { owned: 'example.com', allowWrites: true }).allowWrites, false)
  const c = raw(); c.checks[0].path = 'https://example.org/x'
  assert.throws(() => readConfig(c), /leaves/)
  const e = raw(); e.users.bob.headers.Cookie = '${NO_SUCH_VARIABLE_X}'
  assert.throws(() => readConfig(e), /NO_SUCH_VARIABLE_X is not set/)
})
test('website: finds what was planted', () => withLab(false, async url => {
  const all = (await check(url)).findings.map(f => f.what).join('\n')
  for (const re of [/password form/i, /Cookie session/, /CORS/, /x-powered-by/, /\/\.env is public/, /\/\.git\/HEAD is public/, /\/uploads\/ shows/, /app\.js\.map/, /Content-Security-Policy/, /inside a frame/]) assert.match(all, re)
  assert.doesNotMatch(all, /backup|phpinfo|\.sql/)
}))
test('website: the fixed app has no finding', () => withLab(true, async url => assert.deepEqual((await check(url)).findings, [])))
test('website: refuses a site nobody confirmed', () => assert.rejects(check('https://example.com'), /--owned/))
test('access: a server error after a write is not called a leak', async () => {
  const { createServer } = await import('node:http')
  let broken = false
  const s = createServer((q, r) => { if (q.method === 'PATCH') { broken = true; r.writeHead(500); return r.end() } r.writeHead(broken ? 500 : 200); r.end(broken ? '' : 'MARK') })
  await new Promise(r => s.listen(0, '127.0.0.1', r))
  try {
    const o = await run(readConfig({ baseUrl: `http://127.0.0.1:${s.address().port}`, users: { a: {}, b: {} }, checks: [{ name: 'w', owner: 'a', method: 'PATCH', path: '/', verify: { path: '/', marker: 'MARK' } }] }, { allowWrites: true }))
    assert.equal(o.leaks, 0); assert.ok(o.unclear > 0)
  } finally { s.closeAllConnections(); s.close() }
})
