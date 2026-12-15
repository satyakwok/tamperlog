# Migrations

Migrations are append-only. A released file is never edited, renamed or
deleted, because databases in the field have already applied it. Every
schema change is a new file with the next number (`0002_...sql`), and it must
not alter how existing rows hash.

`PgStore::migrate` applies them; `PgStore::MIGRATION_SQL` holds the SQL for
use with your own migration tool.
