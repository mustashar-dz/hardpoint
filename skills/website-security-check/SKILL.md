---
name: website-security-check
description: Passive security audit of a website the user owns, before launch or for a client. Checks HTTPS and the certificate, security headers, cookies, CORS, exposed .env, .git, backups and logs, directory listing, source maps, and SPF and DMARC against email spoofing, then gives the fixes in order. Use it when the user asks "is my website secure", wants a website vulnerability check, website hardening, a pre-launch checklist, a security report for a client, or asks why emails from their domain are spoofed.
---

# Website security check

A look from outside, with a few dozen normal requests. It does not attack, guess passwords or fill in forms.

## Before

Ask whether the user owns the site or has permission to check it. Without a yes, stop. With a yes:

```bash
node scripts/website.mjs https://example.com --owned
node scripts/website.mjs http://localhost:3000          # before publishing
```

## Read the result

- **high**: fix today. An exposed file also means that what it held is known: change those passwords and keys, and continue with `leaked-secrets`. If something looks planted, continue with `hacked-website-recovery`.
- **medium**: fix before launch.
- **low**: worth doing, not urgent. A missing header is rarely how a site gets hacked. Do not present it as a disaster.

Confirm each high finding yourself before you report it. Do not download exposed data: the first lines are enough.

## Look inside as well

When the code or the host is available, continue where the script cannot:

- **Software:** versions of the platform, plugins and packages (`npm audit`, `composer audit`), and what is no longer used.
- **Forms:** checked on the server, limited in number, no HTML or line breaks in email headers. Uploads limited by type and stored where they cannot run.
- **Database:** queries with parameters only. The web user has no administrator rights.
- **Login:** two-step login for administrators, limited attempts, no shared account. For apps with accounts, use `access-control-test`.
- **Errors:** visitors see a plain message, the details go to a log outside the public folder.
- **Backups:** automatic, stored elsewhere, and restored once with `backup-restore-test`.

## Fix with care

Make one change at a time and reload the site after each one. Start a Content-Security-Policy in report-only mode. Turn on HSTS only when every page and subdomain concerned works in HTTPS, since browsers remember it. Move DMARC from `none` to `quarantine` after reading the reports, or real email may be lost.

## Report

Write it for the owner, in their language and without jargon: what a stranger could do today, what to fix first, who should do it. Then the technical list. End with what was not checked. Never write that a site is 100% secure.
