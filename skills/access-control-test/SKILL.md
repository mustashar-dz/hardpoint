---
name: access-control-test
description: Prove whether one user can read or change another user's data in a web app or API, then fix it and prove the fix. Covers broken access control, IDOR, BOLA, missing authorization, missing login checks, multi-tenant isolation and Supabase or Firebase rules. Use it when the user asks for a security review of an app with accounts, asks "can users see each other's data", built an app with AI and wants to know if it is safe, or before launching anything with logins, orders, invoices, messages or files.
---

# Access control test

Reading the code tells you what should happen. This skill sends the requests and shows what does happen.

## Limits

- Work on a local copy, with test users and test data. Tests that change data run on local hosts only.
- For any other host, ask the user whether they own it or have written permission, and wait for a yes. Then pass `--owned <host>`. Stay with read checks.
- Never use a real customer's account or data.

## Steps

1. **Map what belongs to someone.** Read the routes, controllers, server actions, storage rules and database policies. List every address that takes an id, a file name or a user name, and every address that returns a list. Include exports, PDF files, uploads, search and admin pages: they are forgotten most often.
2. **Create the data.** Two ordinary users and, if the app has roles, one of each. Give each user a record that contains a unique text, such as `ALICE-7F3A`. This is the marker.
3. **Write the config.** Copy the shape below. Take session cookies or tokens from environment variables; never write them in the file.
4. **Run it.**

```bash
node scripts/access.mjs access.json                  # read checks
node scripts/access.mjs access.json --allow-writes   # also POST, PUT, PATCH, DELETE, on a local copy
```

5. **Read each result.**
   - `LEAK`: proved. The other user received the marker, or changed the owner's data.
   - `UNCLEAR`: not proved safe. Open the answer and decide by hand. Never report it as passed.
   - `blocked`: this request, as this user, did not work.
6. **Fix on the server, where the record is loaded.** Put the owner in the query itself (`WHERE id = ? AND user_id = ?`), or enforce it in the database policy. Hiding a button or using ids that are hard to guess is not a fix. Look for the same mistake in every similar route.
7. **Run it again**, then check that the owner can still work. Add the config to the project's tests so the leak cannot return.

## Config

```json
{
  "baseUrl": "http://localhost:3000",
  "users": {
    "alice": { "headers": { "Cookie": "${ALICE_COOKIE}" } },
    "bob": { "headers": { "Authorization": "Bearer ${BOB_TOKEN}" } }
  },
  "checks": [
    { "name": "Read an order", "owner": "alice", "path": "/api/orders/101", "marker": "ALICE-7F3A" },
    { "name": "List orders", "owner": "alice", "path": "/api/orders", "marker": "ALICE-7F3A", "list": true },
    {
      "name": "Change an order", "owner": "alice", "method": "PATCH", "path": "/api/orders/101",
      "body": { "note": "changed" },
      "verify": { "path": "/api/orders/101", "marker": "ALICE-7F3A" }
    }
  ]
}
```

- `list: true`: the address may answer everyone, as long as the marker is absent.
- `allow: ["admin"]`: roles that are allowed, so they are not tested.
- `verify`: read by the owner before and after a write. After a successful write, reset the data before the next run.
- A request with no login is always tried as well.

## Report

Start with what was proved: who reached what, with which request. Then the fix, the second run, and the addresses that were not tested. Do not call the app secure: say what was tested.
