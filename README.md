# Hardpoint

[![test](https://github.com/mustashar-dz/hardpoint/actions/workflows/test.yml/badge.svg)](https://github.com/mustashar-dz/hardpoint/actions/workflows/test.yml)

Five defensive cybersecurity skills for Claude Code and other AI coding agents. They check a website or web app, prove what is wrong, help you fix it, and check again.

![Ten requests reach a wall: five pass through gaps, then the gaps are closed and none pass](preview.webp)

*Hardpoint: a position made strong enough to hold.*

| Skill | The question it answers | Covers |
|---|---|---|
| [`access-control-test`](skills/access-control-test/SKILL.md) | Can one user see another user's data? | Broken access control, IDOR, BOLA, missing authorization, tenant isolation |
| [`leaked-secrets`](skills/leaked-secrets/SKILL.md) | Did a key or password leak, and what now? | Secret scanning in files and git history, API keys, tokens, key rotation |
| [`hacked-website-recovery`](skills/hacked-website-recovery/SKILL.md) | My site was hacked. What do I do? | Malware, backdoors, web shells, WordPress and PHP cleanup, incident response |
| [`website-security-check`](skills/website-security-check/SKILL.md) | Is my website safe to publish? | HTTPS, security headers, cookies, CORS, exposed files, SPF and DMARC, hardening |
| [`backup-restore-test`](skills/backup-restore-test/SKILL.md) | Would my backup really work? | Backup verification, disaster recovery, ransomware preparation |

Each skill has a script that gives facts, and instructions that tell the agent what to do with them. The scripts also work alone. No dependencies, no account, no paid API.

## Proof, not opinion

```
$ npx github:mustashar-dz/hardpoint access access.json

http://localhost:4010: 4 leaks, 0 unclear, 4 blocked, 1 skipped

Read an order  [GET /api/orders/101]  owner: alice
  blocked  as (no login): 401
  LEAK     as bob: 200, the answer contains the owner's marker
...
```

Bob asked for Alice's order and received it. After the fix, the same command shows `blocked`.

## Install

In Claude Code:

```
/plugin install hardpoint --marketplace mustashar-dz/hardpoint
```

Then ask in your own words: *"Can my users see each other's orders?"*, *"I pushed my .env to GitHub"*, *"My WordPress site redirects to a casino"*.

In another agent that reads `SKILL.md` files, copy the folders you need from [`skills/`](skills). Each one works on its own.

## Use the scripts alone

Node 20 or later:

```bash
npx github:mustashar-dz/hardpoint access access.json
npx github:mustashar-dz/hardpoint secrets .
npx github:mustashar-dz/hardpoint compromise ./site-copy --wordpress
npx github:mustashar-dz/hardpoint website https://your-site.com --owned
npx github:mustashar-dz/hardpoint restore backup.zip --live ./site
```

Add `--json` for data, or `--help` for the options. The exit code is 1 when something serious was found, so the scripts fit in CI.

## Try it safely

[`lab/`](lab) is a small shop with planted mistakes, and a repaired version of the same shop.

```bash
git clone https://github.com/mustashar-dz/hardpoint && cd hardpoint
node lab/server.mjs                 # add --fixed for the repaired version
```

In a second terminal:

```bash
node cli/hardpoint.mjs access lab/access.json --allow-writes
node cli/hardpoint.mjs website http://localhost:4010
```

The tests check that every planted mistake is found, and that the repaired shop gives no finding. We wrote this lab ourselves, so it shows that the tools work, not how much they would find in your app.

## Defence only

- Nothing here exploits, guesses passwords or hides its traces.
- A host that is not local needs `--owned`, your confirmation that you own it or may test it.
- Tests that change data run on local copies only.
- Secrets are never printed, not even in `--json`.
- The scripts send nothing to us. `website` contacts the site you name and its DNS records. `compromise --wordpress` asks wordpress.org for the official checksums, with your WordPress version and language.

## What it does not do

- It does not replace a professional penetration test, and it cannot certify that a site is secure.
- The access test covers only the requests you list.
- Malware and secrets are found by known shapes. New or well hidden ones can be missed, and honest code is sometimes flagged.
- A SQL dump is checked but not loaded by the script. The skill explains how to load it into a temporary database.

Each report ends with what was not checked. Read that part too.

## Contribute

A false alarm or a missed case is the most useful report. Open an issue with the smallest example, without real keys or customer data. To report a weakness in Hardpoint itself, see [SECURITY.md](SECURITY.md).

## License

MIT. Made by [Mustashar](https://mustashar.org). This is an independent project, not an Anthropic product.
