#!/usr/bin/env node
// Passive security check of a website you own: a few normal requests, no attack and no login attempt.
import { realpathSync } from 'node:fs'
import { resolveTxt } from 'node:dns/promises'
import { connect } from 'node:tls'
import { fileURLToPath } from 'node:url'

const HELP = `Usage: website.mjs <url> --owned [--json]

  --owned   confirm that you own the site or have permission to check it (not needed for localhost)
  --json    print the result as data

Exit code: 0 nothing serious, 1 something high, 2 could not run.`

const isLocal = h => /^(localhost|127(\.\d+){3}|\[::1\]|.+\.localhost|.+\.test)$/i.test(h)
const ORIGIN = 'https://hardpoint-check.example'
const html = t => /^\s*(?:<!doctype html|<html)/i.test(t)

// Each path counts only when its content proves what it is, so a "not found" page that answers 200 is not reported.
const EXPOSED = [
  ['/.env', 'Settings file with passwords or keys', t => !html(t) && /^[A-Z][A-Z0-9_]*\s*=/m.test(t)],
  ['/.env.production', 'Settings file with passwords or keys', t => !html(t) && /^[A-Z][A-Z0-9_]*\s*=/m.test(t)],
  ['/.git/HEAD', 'Git repository: the whole source code can be downloaded', t => /^(?:ref: refs\/|[a-f0-9]{40}\s*$)/.test(t)],
  ['/wp-config.php.bak', 'Copy of the WordPress settings', t => /DB_PASSWORD/.test(t)],
  ['/wp-config.php~', 'Copy of the WordPress settings', t => /DB_PASSWORD/.test(t)],
  ['/wp-config.php.old', 'Copy of the WordPress settings', t => /DB_PASSWORD/.test(t)],
  ['/backup.zip', 'Backup archive', t => t.startsWith('PK\x03\x04')],
  ['/backup.tar.gz', 'Backup archive', t => t.startsWith('\x1f\x8b')],
  ['/backup.sql', 'Database copy', t => /CREATE TABLE|INSERT INTO|(?:MySQL|MariaDB|PostgreSQL)[\w ]* dump/.test(t)],
  ['/database.sql', 'Database copy', t => /CREATE TABLE|INSERT INTO|(?:MySQL|MariaDB|PostgreSQL)[\w ]* dump/.test(t)],
  ['/dump.sql', 'Database copy', t => /CREATE TABLE|INSERT INTO|(?:MySQL|MariaDB|PostgreSQL)[\w ]* dump/.test(t)],
  ['/.htpasswd', 'Password file', t => !html(t) && /^[^\s:<]+:\S{10,}/.test(t)],
  ['/.vscode/sftp.json', 'Server login of a developer', t => /"host"\s*:/.test(t)],
  ['/phpinfo.php', 'PHP settings page', t => /<title>phpinfo\(\)|PHP Version/.test(t), 'medium'],
  ['/info.php', 'PHP settings page', t => /<title>phpinfo\(\)|PHP Version/.test(t), 'medium'],
  ['/server-status', 'Apache status page', t => /Apache Server Status/.test(t), 'medium'],
  ['/wp-content/debug.log', 'WordPress error log', t => /PHP (?:Notice|Warning|Fatal|Deprecated)/.test(t), 'medium'],
  ['/error_log', 'PHP error log', t => /PHP (?:Notice|Warning|Fatal|Deprecated)/.test(t), 'medium'],
  ['/.DS_Store', 'List of file names from a Mac', t => t.startsWith('\0\0\0\x01Bud1'), 'low'],
]
const FOLDERS = ['/uploads/', '/wp-content/uploads/', '/images/', '/assets/', '/files/', '/backup/']

async function get(url, { limit = 4096, headers = {}, redirect = 'manual' } = {}) {
  const r = await fetch(url, { redirect, headers: { 'user-agent': 'hardpoint-website-check', ...headers }, signal: AbortSignal.timeout(12000) })
  let size = 0
  const parts = []
  if (r.body) for await (const c of r.body) { parts.push(c); size += c.length; if (size >= limit) break }
  return { status: r.status, headers: r.headers, url: r.url, text: Buffer.concat(parts).toString('latin1').slice(0, limit) }
}

const certificate = host => new Promise((done, fail) => {
  const s = connect({ host, port: 443, servername: host, timeout: 10000 }, () => { const c = s.getPeerCertificate(); s.end(); done(c) })
  s.on('error', fail)
  s.on('timeout', () => { s.destroy(); fail(new Error('timeout')) })
})

const txt = async name => { try { return (await resolveTxt(name)).map(r => r.join('')) } catch (e) { if (['ENODATA', 'ENOTFOUND'].includes(e.code)) return []; throw e } }

export async function check(address, { owned = false } = {}) {
  const start = new URL(/^https?:\/\//i.test(address) ? address : `https://${address}`)
  const local = isLocal(start.hostname)
  if (!local && !owned) throw new Error(`Add --owned to confirm that you own ${start.hostname} or have permission to check it`)
  const findings = [], passed = [], notChecked = []
  const add = (level, what, fix) => findings.push({ level, what, fix })

  // Follow redirects by hand, and never leave the domain that was confirmed.
  const bare = h => h.replace(/^www\./, '')
  let url = start, page
  for (let i = 0; ; i++) {
    page = await get(url, { limit: 600000 })
    const to = page.headers.get('location')
    if (page.status < 300 || page.status >= 400 || !to || i === 5) break
    const next = new URL(to, url)
    if (bare(next.hostname) !== bare(start.hostname)) throw new Error(`The site redirects to ${next.hostname}. Check that address if it is yours too`)
    url = next
  }
  if (page.status >= 400) notChecked.push(`The home page answered ${page.status}, so its content may not be the real page`)
  const https = url.protocol === 'https:'
  const h = page.headers

  if (local) notChecked.push('HTTPS, certificate and email records: local address')
  else {
    if (!https) add('high', 'The site opens without HTTPS', 'Install a certificate and redirect every page to https://')
    else {
      try {
        const days = Math.floor((Date.parse((await certificate(url.hostname)).valid_to) - Date.now()) / 864e5)
        if (days < 15) add('high', `The certificate ends in ${days} days`, 'Renew it and check that renewal is automatic')
        else passed.push(`Certificate valid for ${days} more days`)
      } catch (e) { notChecked.push(`Certificate: ${e.message}`) }
      try {
        const r = await get(`http://${url.host}/`)
        if (r.status >= 300 && r.status < 400 && /^https:/i.test(r.headers.get('location') || '')) passed.push('HTTP redirects to HTTPS')
        else add('medium', 'The http:// address does not redirect to https://', 'Add a permanent redirect on the server')
      } catch { passed.push('Nothing answers on http://') }
      const age = Number(/max-age=(\d+)/i.exec(h.get('strict-transport-security') || '')?.[1] || 0)
      age >= 15552000 ? passed.push('HSTS') : add('low', 'HSTS is missing or shorter than six months', 'Strict-Transport-Security: max-age=31536000, once every page works in HTTPS')
    }
  }

  const csp = h.get('content-security-policy') || ''
  ;/(?:default|script)-src/.test(csp) ? passed.push('Content-Security-Policy') : add('medium', csp ? 'The Content-Security-Policy does not limit scripts' : 'No Content-Security-Policy', 'Start with Content-Security-Policy-Report-Only, read the reports, then enforce it')
  if (/script-src[^;]*'unsafe-inline'/.test(csp) && !/script-src[^;]*'(?:nonce-|sha\d{3}-)/.test(csp)) add('low', "The policy allows inline scripts ('unsafe-inline')", 'Use a nonce or a hash for the scripts you need')
  ;/nosniff/i.test(h.get('x-content-type-options') || '') ? passed.push('X-Content-Type-Options') : add('low', 'No X-Content-Type-Options', 'X-Content-Type-Options: nosniff')
  h.get('x-frame-options') || /frame-ancestors/.test(csp) ? passed.push('Protection against framing') : add('medium', 'Another site can show this one inside a frame', "Content-Security-Policy: frame-ancestors 'self'")
  h.get('referrer-policy') ? passed.push('Referrer-Policy') : add('low', 'No Referrer-Policy', 'Referrer-Policy: strict-origin-when-cross-origin')
  for (const k of ['server', 'x-powered-by']) if (/\d+\.\d+/.test(h.get(k) || '')) add('low', `The ${k} header shows a version: ${h.get(k)}`, 'Hide the version, and keep the software updated')

  for (const c of h.getSetCookie?.() || []) {
    const name = c.split('=')[0]
    const session = /sess|sid|auth|token|login/i.test(name)
    const miss = [https && !/;\s*secure/i.test(c) && 'Secure', !/;\s*httponly/i.test(c) && 'HttpOnly', !/;\s*samesite=/i.test(c) && 'SameSite'].filter(Boolean)
    if (miss.length) add(session ? 'medium' : 'low', `Cookie ${name} has no ${miss.join(', ')}`, 'Add the missing attributes. Leave out HttpOnly only if a script must read the cookie')
  }

  const text = page.text
  if (https && /<(?:script|iframe|link|img|form)[^>]+(?:src|href|action)=["']http:\/\/(?!localhost)/i.test(text)) add('medium', 'The page loads or sends something over http://', 'Change these addresses to https://')
  if (/<form(?![^>]*method=["']?post)[^>]*>(?:(?!<\/form>)[\s\S])*type=["']?password/i.test(text)) add('high', 'A password form is sent in the address (GET)', 'Use method="post"')

  const cors = await get(url, { headers: { origin: ORIGIN } })
  if (cors.headers.get('access-control-allow-origin') === ORIGIN)
    cors.headers.get('access-control-allow-credentials') === 'true'
      ? add('high', 'Any website can read answers meant for a logged-in visitor (CORS)', 'Allow a fixed list of origins')
      : add('low', 'CORS repeats any origin', 'Allow a fixed list of origins')

  let missed = 0
  for (const [path, what, proves, level = 'high'] of EXPOSED) {
    try {
      const r = await get(new URL(path, url), { headers: { range: 'bytes=0-4095' } })
      if ([200, 206].includes(r.status) && proves(r.text)) add(level, `${path} is public: ${what}`, level === 'high' ? 'Remove it from the public folder, then change every password or key it holds' : 'Remove it or block access to it')
    } catch { missed++ }
  }
  for (const path of FOLDERS) {
    try { const r = await get(new URL(path, url)); if (r.status === 200 && /<title>Index of \//i.test(r.text)) add('medium', `${path} shows the list of its files`, 'Turn directory listing off (Options -Indexes)') } catch { missed++ }
  }
  if (missed) notChecked.push(`${missed} addresses did not answer`)
  else passed.push(`${EXPOSED.length} sensitive files and ${FOLDERS.length} folders looked for`)

  const scripts = [...text.matchAll(/<script[^>]+src=["']([^"']+)/gi)].map(m => { try { return new URL(m[1], url) } catch {} }).filter(u => u?.origin === url.origin).slice(0, 10)
  for (const s of scripts) {
    try {
      const js = await get(s, { limit: 5e6 })
      const map = /\/\/[#@] sourceMappingURL=(?!data:)(\S+)/.exec(js.text.slice(-2000))?.[1]
      const at = map && new URL(map, s)
      if (at && at.origin === url.origin && /"sourcesContent"\s*:/.test((await get(at, { limit: 5e6 })).text)) { add('low', `The original source code is public: ${at.pathname}`, 'Do not upload .map files, unless the code is already open'); break }
    } catch {}
  }

  if (!local) {
    const domain = bare(url.hostname)
    try {
      const spf = (await txt(domain)).filter(t => /^v=spf1\b/i.test(t))
      if (!spf.length) add('medium', `No SPF record on ${domain}`, 'List the servers that send your email. If you send none: v=spf1 -all')
      else if (spf.length > 1) add('medium', 'Two SPF records: receivers reject both', 'Merge them into one')
      else if (/[+\s]\+?all\b/i.test(spf[0]) && !/[-~?]all\b/i.test(spf[0])) add('high', 'SPF lets any server send email in your name', 'End the record with -all or ~all')
      else passed.push('SPF')
      let name = domain, dmarc = []
      while (name.includes('.') && !(dmarc = (await txt(`_dmarc.${name}`)).filter(t => /^v=DMARC1/i.test(t))).length) name = name.slice(name.indexOf('.') + 1)
      if (!dmarc.length) add('medium', 'No DMARC record: others can send email that looks like yours', 'Start with v=DMARC1; p=none; rua=mailto:you@your-domain, then move to quarantine')
      else if (/;\s*p=none/i.test(dmarc[0])) add('low', 'DMARC only watches (p=none)', 'Move to p=quarantine when the reports are clean')
      else passed.push('DMARC')
    } catch (e) { notChecked.push(`Email records: ${e.code || e.message}`) }
  }

  notChecked.push('Login, user rights, forms, plugins and server settings: this check only looks from outside')
  const rank = { high: 0, medium: 1, low: 2 }
  findings.sort((a, b) => rank[a.level] - rank[b.level])
  return { url: url.href, findings, passed, notChecked }
}

export function format(o) {
  const n = l => o.findings.filter(f => f.level === l).length
  return [`${o.url}: ${n('high')} high, ${n('medium')} medium, ${n('low')} low`, '',
    ...o.findings.flatMap(f => [`  ${f.level.padEnd(6)}  ${f.what}`, `          Fix: ${f.fix}`]),
    '', `Passed: ${o.passed.join('; ') || 'nothing'}`, 'Not checked:', ...o.notChecked.map(t => `  ${t}`)].join('\n')
}

export async function main(argv) {
  const url = argv.find(a => !a.startsWith('--'))
  if (!url || argv.includes('--help')) { console.log(HELP); return url ? 0 : 2 }
  const o = await check(url, { owned: argv.includes('--owned') })
  console.log(argv.includes('--json') ? JSON.stringify(o, null, 2) : format(o))
  return o.findings.some(f => f.level === 'high') ? 1 : 0
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2)).then(c => { process.exitCode = c }, e => { console.error(`Could not run: ${e.cause?.message || e.message}`); process.exitCode = 2 })
