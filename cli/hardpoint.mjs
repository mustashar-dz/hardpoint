#!/usr/bin/env node
const TOOLS = {
  access: ['access-control-test/scripts/access.mjs', "can one user reach another user's data?"],
  secrets: ['leaked-secrets/scripts/secrets.mjs', 'keys and passwords in the files and the git history'],
  compromise: ['hacked-website-recovery/scripts/compromise.mjs', 'signs of a break-in in a copy of a website'],
  website: ['website-security-check/scripts/website.mjs', 'passive check of a website you own'],
  restore: ['backup-restore-test/scripts/restore.mjs', 'does this backup really restore?'],
}
const [name, ...rest] = process.argv.slice(2)
if (!Object.hasOwn(TOOLS, name ?? '')) {
  console.log(`Usage: hardpoint <tool> [options]\n\n${Object.entries(TOOLS).map(([k, [, t]]) => `  ${k.padEnd(11)} ${t}`).join('\n')}\n\nhardpoint <tool> --help shows the options.`)
  process.exitCode = name && name !== '--help' ? 2 : 0
} else {
  try { process.exitCode = await (await import(`../skills/${TOOLS[name][0]}`)).main(rest) }
  catch (e) { console.error(`Could not run: ${e.cause?.message || e.message}`); process.exitCode = 2 }
}
