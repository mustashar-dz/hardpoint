#!/usr/bin/env node
// Looks for signs of a break-in in a copy of a website. Reads only: it never runs, changes or deletes a file.
import { readFileSync, readdirSync, statSync, existsSync, writeFileSync, realpathSync } from 'node:fs'
import { join, relative, extname, basename, sep } from 'node:path'
import { createHash } from 'node:crypto'
import { fileURLToPath } from 'node:url'

const HELP = `Usage: compromise.mjs <site folder> [--clean <folder>] [--wordpress] [--since YYYY-MM-DD] [--evidence <file>] [--json]

  --clean <folder>    compare with a copy you trust
  --wordpress         compare WordPress core with the official checksums (asks api.wordpress.org, sends the version only)
  --since <date>      also list files changed since that day
  --evidence <file>   write the SHA-256, size and date of every file, before you clean anything
  --json              print the result as data

Exit code: 0 nothing found, 1 strong signs, 2 only weaker signs or could not run.`

const INPUT = String.raw`\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b`
const RUN = String.raw`(?:eval|assert|system|exec|shell_exec|passthru|popen|proc_open|create_function|call_user_func(?:_array)?)`
const PHP = [
  ['strong', 'Runs code or commands that come from the visitor', new RegExp(String.raw`\b${RUN}\s*\([^;]{0,200}${INPUT}`, 'i')],
  ['strong', 'Runs hidden (encoded) code', /\b(?:eval|assert)\s*\(\s*@?(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin|rawurldecode)\s*\(/i],
  ['strong', 'Calls a function whose name comes from the visitor', new RegExp(String.raw`${INPUT}\s*\[[^\]]+\]\s*\(`, 'i')],
  ['strong', 'Writes a file with content from the visitor', new RegExp(String.raw`\b(?:file_put_contents|fwrite)\s*\([^;]{0,200}${INPUT}`, 'i')],
  ['strong', 'preg_replace that executes its result', /preg_replace\s*\(\s*(['"])([^\w\s\\]).{0,200}?\2[a-z]*e[a-z]*\1/i],
  ['medium', 'Function name built from small pieces', /(?:chr\(\d+\)\s*\.\s*){5,}|(?:["']\w{1,3}["']\s*\.\s*){6,}/i],
  ['medium', 'Long encoded text next to a decoder', /(?:base64_decode|gzinflate|hex2bin)[\s\S]{0,200}["'][A-Za-z0-9+/=]{500,}["']/i],
  ['medium', 'Includes a file hidden behind escaped characters', /@?(?:include|require)(?:_once)?\s*\(?\s*["'](?:[^"']*\\x[0-9a-f]{2}){4,}/i],
]
const WEB = [
  ['medium', 'Script that decodes and runs hidden code', /eval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i],
  ['medium', 'Script built from character codes', /String\.fromCharCode\s*\((?:\s*\d+\s*,){25,}/i],
  ['medium', 'Invisible frame from another site', /<iframe[^>]+src=["']?https?:[^>]*(?:display\s*:\s*none|width=["']?[01]["'\s>]|visibility\s*:\s*hidden)/i],
  ['medium', 'Block of links hidden from visitors', /<(?:div|span)[^>]+style=["'][^"']*(?:left\s*:\s*-\d{4,}px|display\s*:\s*none)[^"']*["'][^>]*>\s*(?:<a\s[^>]+href=["']https?:[^>]+>[^<]*<\/a>\s*){3,}/i],
]
const HTACCESS = [
  ['strong', 'Loads a file before every page', /^\s*php_value\s+auto_(?:prepend|append)_file/im],
  ['strong', 'Runs images or text files as PHP', /^\s*(?:AddType|AddHandler|SetHandler)\s[^\n]*php[^\n]*\.(?:jpe?g|png|gif|ico|txt|css)\b/im],
  ['medium', 'Sends visitors from search engines or phones elsewhere', /RewriteCond\s+%\{HTTP_(?:REFERER|USER_AGENT)\}[^\n]*(?:google|bing|yahoo|android|iphone)[\s\S]{0,400}RewriteRule[^\n]*https?:\/\//i],
]
const PHP_EXT = /\.(?:php\d?|phtml|phar|inc)$/i
const MEDIA = new Set(['.jpg', '.jpeg', '.png', '.gif', '.ico', '.webp', '.svg', '.css', '.txt'])
const UPLOADS = /(?:^|\/)(?:uploads?|images?|img|media|cache|tmp|files)\//i
const MAX = 5 * 1024 * 1024
const hash = (b, a = 'sha256') => createHash(a).update(b).digest('hex')

function* walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name)
    if (e.isDirectory()) { if (e.name !== '.git' && e.name !== 'node_modules') yield* walk(p) }
    else yield { path: p, link: e.isSymbolicLink() }
  }
}
const lineOf = (text, i) => text.slice(0, i).split('\n').length

export function inspect(name, buf) {
  const out = []
  const ext = extname(name).toLowerCase()
  const text = buf.toString('latin1')
  const isPhp = PHP_EXT.test(name)
  const test = rules => { for (const [level, what, re] of rules) { const m = re.exec(text); if (m) out.push({ level, what, file: name, line: lineOf(text, m.index) }) } }
  if (isPhp) test(PHP)
  if (isPhp || ['.js', '.html', '.htm', '.sql'].includes(ext)) test(WEB)
  if (basename(name) === '.htaccess') test(HTACCESS)
  if (basename(name) === '.user.ini' && /auto_(?:prepend|append)_file/i.test(text)) out.push({ level: 'strong', what: 'Loads a file before every page', file: name, line: 1 })
  if (isPhp && UPLOADS.test(name) && !/^<\?php\s*(?:\/\/[^\n]*|\/\*[\s\S]*?\*\/)?\s*(?:\?>)?\s*$/.test(text))
    out.push({ level: 'medium', what: 'PHP file in a folder made for uploads or cache', file: name, line: 1 })
  if (/\.(?:jpe?g|png|gif|ico|txt|pdf)\.(?:php\d?|phtml)$|\.php\d?\.(?:jpe?g|png|gif|ico|txt)$/i.test(name))
    out.push({ level: 'medium', what: 'Double extension that hides PHP', file: name, line: 1 })
  // Random bytes in a photo can spell "<?=", so readable text must follow the tag.
  if (MEDIA.has(ext)) { const i = text.search(/<\?(?:php\s[\t\r\n\x20-\x7e]{6}|=[\t\r\n\x20-\x7e]{16})/i); if (i >= 0) out.push({ level: ext === '.txt' ? 'medium' : 'strong', what: 'PHP code inside an image or style file', file: name, line: lineOf(text, i) }) }
  return out
}

async function wordpress(root, files, fetcher = fetch) {
  const vf = join(root, 'wp-includes', 'version.php')
  if (!existsSync(vf)) return { note: 'WordPress was not found in this folder', findings: [] }
  const v = readFileSync(vf, 'utf8')
  const version = /\$wp_version\s*=\s*'([\d.]+)'/.exec(v)?.[1]
  const locale = /\$wp_local_package\s*=\s*'(\w+)'/.exec(v)?.[1] || 'en_US'
  if (!version) return { note: 'The WordPress version could not be read: compare with --clean', findings: [] }
  let sums
  try {
    const r = await fetcher(`https://api.wordpress.org/core/checksums/1.0/?version=${version}&locale=${locale}`, { signal: AbortSignal.timeout(20000) })
    sums = (await r.json()).checksums
  } catch (e) { return { note: `Official checksums could not be read: ${e.message}`, findings: [] } }
  if (!sums) return { note: `No official checksums for WordPress ${version} (${locale})`, findings: [] }
  const findings = []
  for (const [f, sum] of Object.entries(sums)) {
    if (f.startsWith('wp-content/')) continue
    const p = join(root, f)
    if (!existsSync(p)) findings.push({ level: 'light', what: 'WordPress core file is missing', file: f })
    else if (hash(readFileSync(p), 'md5') !== sum) findings.push({ level: 'strong', what: 'WordPress core file differs from the official one', file: f })
  }
  for (const f of files)
    if (/^wp-(?:admin|includes)\//.test(f) && !sums[f]) findings.push({ level: 'strong', what: 'File that does not belong to WordPress core', file: f })
  return { note: `WordPress ${version} (${locale}) core compared with the official checksums. Plugins and themes are not covered by them.`, findings }
}

export async function examine(root, { clean, wp, since, evidence, fetcher } = {}) {
  for (const d of [root, clean].filter(Boolean)) if (!existsSync(d) || !statSync(d).isDirectory()) throw new Error(`${d} is not a folder`)
  if (since && Number.isNaN(Date.parse(since))) throw new Error(`${since} is not a date`)
  const findings = [], notes = [], names = [], manifest = [], recent = []
  for (const { path, link } of walk(root)) {
    const name = relative(root, path).split(sep).join('/')
    if (link) { notes.push(`Link not followed: ${name}`); continue }
    const s = statSync(path)
    if (!s.isFile()) continue
    names.push(name)
    const buf = readFileSync(path)
    if (evidence) manifest.push({ file: name, size: s.size, modified: s.mtime.toISOString(), sha256: hash(buf) })
    if (since && s.mtimeMs >= Date.parse(since)) recent.push({ file: name, modified: s.mtime.toISOString().slice(0, 16).replace('T', ' ') })
    if (s.size > MAX) notes.push(`Content not read, over 5 MB: ${name}`)
    else findings.push(...inspect(name, buf))
    if (clean) {
      const c = join(clean, name)
      if (!existsSync(c)) findings.push({ level: PHP_EXT.test(name) ? 'medium' : 'light', what: 'Not in the clean copy', file: name })
      else if (hash(readFileSync(c)) !== hash(buf)) findings.push({ level: PHP_EXT.test(name) || /\.(?:js|htaccess)$/.test(name) ? 'medium' : 'light', what: 'Differs from the clean copy', file: name })
    }
  }
  if (clean) for (const { path, link } of walk(clean)) {
    const name = relative(clean, path).split(sep).join('/')
    if (!link && !existsSync(join(root, name))) findings.push({ level: 'light', what: 'Missing from the site', file: name })
  }
  if (wp) { const w = await wordpress(root, names, fetcher); notes.push(w.note); findings.push(...w.findings) }
  if (evidence) {
    writeFileSync(evidence, JSON.stringify({ taken: new Date().toISOString(), folder: realpathSync(root), files: manifest }, null, 1), { flag: 'wx' })
    notes.push(`Evidence written to ${evidence}`)
  }
  const rank = { strong: 0, medium: 1, light: 2 }
  findings.sort((a, b) => rank[a.level] - rank[b.level] || a.file.localeCompare(b.file))
  recent.sort((a, b) => b.modified.localeCompare(a.modified))
  return { folder: root, files: names.length, findings, recent, notes }
}

export function format(o) {
  const n = l => o.findings.filter(f => f.level === l).length
  const L = [`${o.folder}: ${n('strong')} strong signs, ${n('medium')} medium, ${n('light')} light (${o.files} files)`, '']
  for (const f of o.findings) L.push(`  ${f.level.padEnd(6)}  ${f.file}${f.line ? `:${f.line}` : ''}`, `          ${f.what}`)
  if (o.recent.length) L.push('', 'Changed since that day, newest first:', ...o.recent.slice(0, 40).map(r => `  ${r.modified}  ${r.file}`), ...(o.recent.length > 40 ? [`  and ${o.recent.length - 40} more`] : []))
  L.push('', ...o.notes, 'A sign is a reason to open the file, not proof. No sign is not proof that the site is clean.', 'The database, scheduled tasks and server accounts are not checked by this script.')
  return L.join('\n')
}

export async function main(argv) {
  const opt = k => (argv.includes(k) ? argv[argv.indexOf(k) + 1] : undefined)
  const withValue = ['--clean', '--since', '--evidence']
  const root = argv.find((a, i) => !a.startsWith('--') && !withValue.includes(argv[i - 1]))
  if (!root || argv.includes('--help')) { console.log(HELP); return root ? 0 : 2 }
  const o = await examine(root, { clean: opt('--clean'), since: opt('--since'), evidence: opt('--evidence'), wp: argv.includes('--wordpress') })
  console.log(argv.includes('--json') ? JSON.stringify(o, null, 2) : format(o))
  return o.findings.some(f => f.level === 'strong') ? 1 : o.findings.length ? 2 : 0
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url))
  main(process.argv.slice(2)).then(c => { process.exitCode = c }, e => { console.error(`Could not run: ${e.message}`); process.exitCode = 2 })
