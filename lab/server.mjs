// Practice target with planted mistakes. Never put it online.
//   node lab/server.mjs            the vulnerable version, http://localhost:4010
//   node lab/server.mjs --fixed    the same app, repaired
import { createServer } from 'node:http'
import { fileURLToPath } from 'node:url'
import { realpathSync } from 'node:fs'

export function lab({ fixed = false } = {}) {
  const sessions = { 'alice-test-session': 'alice', 'bob-test-session': 'bob', 'admin-test-session': 'admin' }
  const orders = {
    101: { id: 101, owner: 'alice', note: 'ALICE-ORDER-7F3A', address: '1 Test Street' },
    202: { id: 202, owner: 'bob', note: 'BOB-ORDER-9C1D', address: '2 Test Street' },
  }
  const invoices = { 101: 'Invoice for ALICE-INVOICE-51E0' }
  return createServer(async (req, res) => {
    const url = new URL(req.url, 'http://localhost')
    const user = sessions[/session=([\w-]+)/.exec(req.headers.cookie || '')?.[1]]
    const send = (status, body, headers = {}) => {
      if (fixed) Object.assign(headers, {
        'content-security-policy': "default-src 'self'; frame-ancestors 'self'", 'x-content-type-options': 'nosniff', 'referrer-policy': 'strict-origin-when-cross-origin',
      })
      const text = typeof body === 'string'
      res.writeHead(status, { 'content-type': text ? 'text/html' : 'application/json', ...headers })
      res.end(text ? body : JSON.stringify(body))
    }
    const p = url.pathname
    const id = /^\/api\/orders\/(\d+)$/.exec(p)?.[1]
    if (id) {
      if (!user) return send(401, { error: 'login' })
      const order = orders[id]
      if (!order) return send(404, { error: 'not found' })
      const mine = order.owner === user || user === 'admin'
      if (fixed && !mine) return send(404, { error: 'not found' })              // planted 1: any user reads any order
      if (req.method === 'PATCH') {                                              // planted 2: any user changes any order
        let body = ''
        for await (const c of req) body += c
        Object.assign(order, { note: String(JSON.parse(body).note) })
      }
      return send(200, order)
    }
    if (p === '/api/orders') {
      if (!user) return send(401, { error: 'login' })
      return send(200, Object.values(orders).filter(o => o.owner === user))      // correct in both versions
    }
    if (p === '/invoices/101.html') {
      if (fixed && user !== 'alice') return send(user ? 404 : 401, 'No')         // planted 3: no login needed
      return send(200, invoices[101])
    }
    if (p === '/') {
      const origin = req.headers.origin
      return send(200, fixed
        ? '<!doctype html><title>Lab</title><form method="post"><input type="password" name="p"></form>'
        : '<!doctype html><title>Lab</title><form action="/login"><input type="password" name="p"></form><script src="/app.js"></script>', {   // planted 4: password in the address
        'set-cookie': fixed ? 'session=x; HttpOnly; SameSite=Lax' : 'session=x',                                      // planted 5
        ...(!fixed && origin ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true' } : {}), // planted 6
        ...(fixed ? {} : { 'x-powered-by': 'LabServer/1.2.3' }),                                                      // planted 7
      })
    }
    if (!fixed) {
      if (p === '/.env') return send(200, 'APP_MODE=lab\nDB_PASSWORD=not-a-real-one\n', { 'content-type': 'text/plain' })   // planted 8
      if (p === '/.git/HEAD') return send(200, 'ref: refs/heads/main\n', { 'content-type': 'text/plain' })                  // planted 9
      if (p === '/uploads/') return send(200, '<html><title>Index of /uploads/</title></html>')                             // planted 10
      if (p === '/app.js') return send(200, 'let a=1\n//# sourceMappingURL=app.js.map', { 'content-type': 'text/javascript' })
      if (p === '/app.js.map') return send(200, { version: 3, sourcesContent: ['let a = 1'] })                              // planted 11
    }
    // Both versions answer 200 to unknown pages, as many real sites do. This must not be reported as an exposed file.
    send(200, '<!doctype html><title>Lab</title><p>Page not found</p>')
  })
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const fixed = process.argv.includes('--fixed')
  lab({ fixed }).listen(4010, '127.0.0.1', () => console.log(`Lab (${fixed ? 'fixed' : 'vulnerable'}): http://localhost:4010`))
}
