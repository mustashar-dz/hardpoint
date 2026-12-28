---
name: leaked-secrets
description: Find leaked API keys, tokens, passwords, private keys and database URLs in a project and its whole git history, then revoke, replace and clean them in the right order. Use it for secret scanning, when a key was committed or pushed to GitHub, when a .env file was exposed, when a provider emails about an exposed key or an unexpected bill arrives, before making a repository public, and before sharing code.
---

# Leaked secrets

The first move after a leak is to revoke the key. Deleting the line, or the commit, does not help while the key still works.

## Find

```bash
node scripts/secrets.mjs .            # files and full git history
node scripts/secrets.mjs . --json
```

The report never shows a secret, only its kind, first characters, length and a fingerprint. Keep it that way: do not print, log or paste a full value into the chat, a commit or an issue.

- `SECRET`: the shape belongs to a known provider.
- `review`: open the line and decide. Browser keys, such as Google Maps or Supabase `anon`, are meant to be public but must be restricted at the provider.
- To silence a false alarm, put its fingerprint in `.hardpointignore`.

Also check what git ignores but the server may publish: `.env` in a public folder, source maps, built JavaScript, logs and old archives.

## Respond, in this order

1. **Say what the key opens**: which service, live or test, read or write, and since when it has been visible.
2. **Revoke or rotate it at the provider.** The user does this in the provider's own page. If stopping the key would take the site down, create the new one first, put it in place, then revoke the old one within minutes.
3. **Put the new key outside the code**: an environment variable or the host's secret store. Add the file to `.gitignore`, and commit an `.env.example` with empty values.
4. **Look for use by someone else**: the provider's logs, unknown servers, new users or keys, messages sent, charges. A database password also means checking who could reach the database.
5. **Prove that the old key is dead.** With the user's agreement, make one harmless read request with it, and expect a refusal. Read the key from the environment so it does not stay in the shell history.
6. **Clean the history only if it is still useful**, for example before making a private repository public. `git filter-repo` rewrites every commit and forces every colleague to clone again. Ask first, and make a backup. Copies, forks and caches may keep the old commits, which is why step 2 comes first.
7. **Prevent the next one**: turn on the push protection of the git host, and run this scan before each release.

## Report

For each key: where it was, how long it was visible, whether it was pushed, revoked yes or no, replaced yes or no, signs of use. Say clearly which steps are still open. A clean scan means that no known shape was found, not that no secret exists.
