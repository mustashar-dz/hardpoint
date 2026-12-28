import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, utimesSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { tmpdir } from 'node:os'
import { spawnSync } from 'node:child_process'
import { gzipSync } from 'node:zlib'
import { createHash } from 'node:crypto'
import { scan, findIn, format as showSecrets } from '../skills/leaked-secrets/scripts/secrets.mjs'
import { examine, inspect } from '../skills/hacked-website-recovery/scripts/compromise.mjs'
import { test as restore } from '../skills/backup-restore-test/scripts/restore.mjs'

const temp = t => { const d = mkdtempSync(join(tmpdir(), 'hardpoint-test-')); t.after(() => rmSync(d, { recursive: true, force: true })); return d }
const put = (dir, files) => { for (const [n, c] of Object.entries(files)) { mkdirSync(dirname(join(dir, n)), { recursive: true }); writeFileSync(join(dir, n), c) } }
const sh = (cwd, cmd, ...a) => { const r = spawnSync(cmd, a, { cwd, encoding: 'utf8' }); assert.equal(r.status, 0, r.stderr); return r.stdout }
const git = (d, ...a) => sh(d, 'git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', ...a)

// Built from pieces, so that no scanner takes this file for a leak or for malware.
const letters = 'aB3dE5gH7jK9mN2pQ4sT6vW8yZ1cF0xRkLu'
const KEY = {
  aws: 'AK' + 'IA' + 'QWERTYUIOPASDFG2', github: 'gh' + 'p_' + letters + 'qq', stripe: 'sk' + '_live_' + letters.slice(0, 24),
  db: 'postgres' + '://shop:' + 'Tr0ub4dor' + '@db.internal/shop', pem: '-----BEGIN RSA ' + 'PRIVATE KEY-----',
}
const EV = 'ev' + 'al', B64 = 'base64' + '_decode', POST = '$_' + 'POST'

test('secrets: current files, history, and a masked report', async t => {
  const d = temp(t)
  git(d, 'init', '-q', '-b', 'main')
  put(d, { 'config.js': `const a = "${KEY.aws}"\nconst s = "${KEY.stripe}"`, 'old.txt': `token ${KEY.github}` })
  git(d, 'add', '.'); git(d, 'commit', '-qm', 'one')
  rmSync(join(d, 'old.txt')); git(d, 'add', '-A'); git(d, 'commit', '-qm', 'two')
  put(d, { '.gitignore': '.env', '.env': `X=${KEY.db}` })
  const o = await scan(d)
  assert.deepEqual(o.findings.map(f => f.kind).sort(), ['AWS access key', 'GitHub token', 'Stripe live key'])
  const gone = o.findings.find(f => f.kind === 'GitHub token')
  assert.equal(gone.now.length, 0); assert.equal(gone.commits.length, 1)
  assert.equal(gone.commits[0].file, 'old.txt')
  const report = showSecrets(o) + JSON.stringify(o)
  for (const v of Object.values(KEY)) assert.ok(!report.includes(v), 'a secret was printed')
  put(d, { '.hardpointignore': o.findings.map(f => f.fingerprint).join('\n') })
  assert.equal((await scan(d)).findings.length, 0)
})
test('secrets: a pushed key is marked as public', async t => {
  const d = temp(t), r = temp(t)
  git(r, 'init', '-q', '--bare')
  git(d, 'init', '-q', '-b', 'main'); put(d, { a: KEY.aws }); git(d, 'add', '.'); git(d, 'commit', '-qm', 'x')
  assert.ok(!(await scan(d)).findings[0].onRemote)
  git(d, 'remote', 'add', 'origin', r); git(d, 'push', '-q', '-u', 'origin', 'main')
  assert.equal((await scan(d)).findings[0].onRemote, true)
})
test('secrets: kinds, and values that are not secrets', () => {
  assert.equal(findIn(KEY.db)[0].kind, 'Database URL with password')
  assert.equal(findIn(KEY.pem)[0].kind, 'Private key')
  const jwt = 'eyJ' + 'hbGciOiJIUzI1NiJ9.' + Buffer.from('{"role":"service_role"}').toString('base64url') + '.' + letters
  assert.equal(findIn(jwt)[0].kind, 'Supabase service role key')
  for (const s of ['password = "your-password-here"', 'api_key: "${API_KEY}"', 'const token = getToken()', 'postgres://user:example@localhost/db', 'secret: "aaaaaaaaaaaaaaaa"', 'password: "Enter your password"'])
    assert.deepEqual(findIn(s), [], s)
})
test('secrets: works without git', async t => {
  const d = temp(t); put(d, { 'a/b.txt': KEY.stripe, 'node_modules/x.js': KEY.aws })
  const o = await scan(d); assert.equal(o.git, false); assert.equal(o.findings.length, 1)
})

test('compromise: planted signs', () => {
  const see = (n, c) => inspect(n, Buffer.from(c)).map(f => f.level)
  assert.deepEqual(see('a.php', `<?php ${EV}(${B64}("eA=="));`), ['strong'])
  assert.deepEqual(see('a.php', `<?php @${EV}(${POST}["x"]);`), ['strong'])
  assert.deepEqual(see('a.php', `<?php ${POST}["f"](${POST}["a"]);`), ['strong'])
  assert.deepEqual(see('a.php', `<?php file_put_contents("x", ${POST}["c"]);`), ['strong'])
  assert.deepEqual(see('img/logo.png', `\x89PNG <?php echo 1;`), ['strong'])
  assert.deepEqual(see('.htaccess', 'php_value auto_prepend_file "/tmp/x"'), ['strong'])
  assert.deepEqual(see('.htaccess', 'AddType application/x-httpd-php .jpg'), ['strong'])
  assert.deepEqual(see('wp-content/uploads/2026/a.php', '<?php echo 1;'), ['medium'])
  assert.deepEqual(see('index.html', `<iframe src="https://x.example" style="display:none">`), ['medium'])
})
test('compromise: ordinary code is left alone', () => {
  for (const [n, c] of Object.entries({
    'a.php': `<?php $x = ${B64}($row["data"]); echo htmlspecialchars(${POST}["name"]); $r = preg_replace('/a/i', 'b', $s);`,
    'wp-content/uploads/index.php': '<?php\n// Silence is golden.\n', '.htaccess': 'RewriteEngine On\nRewriteRule ^ index.php [L]',
    'a.js': 'JSON.parse(atob(x)); setTimeout(f, 10)', 'index.html': '<iframe src="https://maps.example" width="600"></iframe>', 'logo.png': '\x89PNG', 'photo.jpg': '\xff\xd8<?=\x01\x9c\xfe\x02\x88\x11',
  })) assert.deepEqual(inspect(n, Buffer.from(c)), [], n)
})
test('compromise: clean copy, evidence, WordPress checksums', async t => {
  const site = temp(t), clean = temp(t), out = temp(t)
  put(clean, { 'index.php': '<?php echo 1;', 'about.php': '<?php echo 2;' })
  put(site, { 'index.php': '<?php echo 9;', 'new.php': '<?php echo 3;' })
  const evidence = join(out, 'e.json')
  const o = await examine(site, { clean, evidence })
  assert.deepEqual(o.findings.map(f => `${f.file} ${f.what}`).sort(), ['about.php Missing from the site', 'index.php Differs from the clean copy', 'new.php Not in the clean copy'])
  assert.equal(JSON.parse(readFileSync(evidence)).files.length, 2)
  await assert.rejects(examine(site, { evidence }), /EEXIST/)
  const wp = temp(t), ver = "<?php\n$wp_version = '9.9';"
  const md5 = s => createHash('md5').update(s).digest('hex')
  put(wp, { 'wp-includes/version.php': ver, 'wp-includes/a.php': '<?php // changed', 'wp-admin/extra.php': '<?php echo 1;' })
  const fetcher = async u => { assert.match(u, /version=9\.9&locale=en_US/); return { json: async () => ({ checksums: { 'wp-includes/version.php': md5(ver), 'wp-includes/a.php': md5('<?php // real') } }) } }
  const w = await examine(wp, { wp: true, fetcher })
  assert.deepEqual(w.findings.map(f => f.file).sort(), ['wp-admin/extra.php', 'wp-includes/a.php'])
})

test('restore: a good archive works and matches the site', async t => {
  const d = temp(t); put(d, { 'site/index.html': 'a', 'site/css/a.css': 'b' })
  sh(d, 'tar', '-czf', 'good.tar.gz', 'site')
  const o = await restore(join(d, 'good.tar.gz'), { live: join(d, 'site'), require: ['index.html', 'css/'] })
  assert.equal(o.verdict, 'WORKS'); assert.ok(o.facts.some(f => /2 same, 0 changed, 0 missing/.test(f)))
})
test('restore: damaged, old, empty and incomplete backups fail', async t => {
  const d = temp(t); put(d, { 'site/a.txt': 'x'.repeat(9000) + Math.random(), 'site/b.txt': 'b', 'empty.zip': '' })
  sh(d, 'tar', '-czf', 'ok.tar.gz', 'site')
  const b = readFileSync(join(d, 'ok.tar.gz'))
  writeFileSync(join(d, 'cut.tar.gz'), b.subarray(0, b.length / 2))
  assert.equal((await restore(join(d, 'cut.tar.gz'))).verdict, 'FAILS')
  assert.equal((await restore(join(d, 'empty.zip'))).verdict, 'FAILS')
  assert.equal((await restore(join(d, 'ok.tar.gz'), { require: ['c.txt'] })).verdict, 'FAILS')
  utimesSync(join(d, 'ok.tar.gz'), new Date('2020-01-01'), new Date('2020-01-01'))
  assert.match((await restore(join(d, 'ok.tar.gz'), { maxAge: 7 })).problems[0], /days old/)
  put(d, { 'site/c.txt': 'c' })
  assert.match((await restore(join(d, 'ok.tar.gz'), { live: join(d, 'site') })).problems[0], /1 of 3 files/)
})
test('restore: an archive that escapes its folder is refused', async t => {
  const d = temp(t); put(d, { 'in/x.txt': 'x', 'evil.txt': 'e' })
  sh(join(d, 'in'), 'tar', '-cPf', '../evil.tar', '../evil.txt')
  assert.match((await restore(join(d, 'evil.tar'))).problems[0], /outside its folder/)
})
test('restore: SQL dumps, whole and cut', async t => {
  const d = temp(t)
  const sql = "-- MySQL dump 10.13\nCREATE TABLE `users` (\n id int);\nINSERT INTO `users` VALUES (1);\n-- Dump completed on 2026-12-28\n"
  put(d, { 'a.sql': sql, 'a.sql.gz': gzipSync(sql), 'cut.sql': sql.replace(/-- Dump completed.*/, ''), 'pg.sql': '--\n-- PostgreSQL database dump\n--\nCREATE TABLE public.users (id int);\nCOPY public.users (id) FROM stdin;\n1\n\\.\n--\n-- PostgreSQL database dump complete\n--\n' })
  for (const f of ['a.sql', 'a.sql.gz', 'pg.sql']) assert.equal((await restore(join(d, f), { require: ['users'] })).verdict, 'LOOKS COMPLETE, NOT RESTORED', f)
  assert.match((await restore(join(d, 'cut.sql'))).problems[0], /it was cut/)
})
test('restore: SQLite, good and damaged, and the backup is not touched', async t => {
  const d = temp(t), f = join(d, 'a.db')
  sh(d, 'sqlite3', f, 'create table users(id); insert into users values(1),(2);')
  const before = readFileSync(f)
  const o = await restore(f, { require: ['users'] })
  assert.equal(o.verdict, 'WORKS'); assert.match(o.facts[1], /users 2 rows/)
  assert.deepEqual(readFileSync(f), before); assert.ok(!existsSync(`${f}-journal`))
  writeFileSync(join(d, 'bad.db'), 'not a database at all, only text'.repeat(40))
  assert.equal((await restore(join(d, 'bad.db'))).verdict, 'FAILS')
})
