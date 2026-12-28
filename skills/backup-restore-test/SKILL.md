---
name: backup-restore-test
description: Test whether a website or database backup really restores, in an isolated temporary folder, before it is needed. Checks zip and tar archives, MySQL, MariaDB and PostgreSQL dumps and SQLite files for damage, missing files, empty tables, cut dumps and age. Use it for backup verification, disaster recovery and ransomware preparation, before a migration, an update or a cleanup, when taking over a client's site, or when the user says "we have backups" and nobody has ever restored one.
---

# Backup restore test

A backup that was never restored is a hope. This skill turns it into a fact.

## Rules

- Never restore over the live site or into the live database.
- Work on a copy of the backup. It contains real data: keep it on this machine and delete the temporary files afterwards.

## 1. Test the file

```bash
node scripts/restore.mjs backup.zip --live ./site --require index.php --require uploads/ --max-age-days 7
node scripts/restore.mjs database.sql.gz --require users --require orders
node scripts/restore.mjs app.sqlite --require users
```

- `WORKS`: restored in a temporary folder, opened and counted.
- `LOOKS COMPLETE, NOT RESTORED`: a SQL dump was read to its end, but not loaded. Continue with step 2.
- `FAILS`: read the problems. Tell the user at once if this is the only backup, and make a new one before anything else.

## 2. Load a SQL dump into a temporary database

First look for `CREATE DATABASE`, `USE` or `\connect` in the dump: they can point to another database. Then, with Docker:

```bash
docker run -d --rm --name restore-test --network none -e MYSQL_ROOT_PASSWORD=temporary -e MYSQL_DATABASE=restored mysql:8
until docker logs restore-test 2>&1 | grep -q 'port: 3306'; do sleep 2; done
docker exec -i restore-test mysql -uroot -ptemporary restored < database.sql
docker exec restore-test mysql -uroot -ptemporary restored -e 'SELECT COUNT(*), MAX(created_at) FROM orders'
docker stop restore-test
```

Use the same database version as the live site. For PostgreSQL, use the `postgres` image and `psql -v ON_ERROR_STOP=1`. Without Docker, use an empty local database with a new name.

The newest date in the most active table matters more than the file's date. It shows how much work would be lost.

## 3. Open the site

Start the restored files with the restored database on a local address. Check the home page, a login, a recent record and an uploaded picture. Turn email and payments off first, so the copy cannot contact real customers.

## 4. Judge the plan, not only the file

- Is a copy kept away from the server and its hosting account? One stolen password should not reach both.
- Can the website itself delete its backups? Then ransomware can as well.
- Are files, database, configuration and DNS all covered?
- How far back do the copies go? A break-in is often noticed weeks later.
- Who gets a message when a backup fails?

## Report

The verdict, the date of the newest data, how long the restore took, what was missing, and the date of the next test. Say which of the steps above were not done.
