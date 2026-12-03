# Database migrations

Sprint II changes to the database are added here as numbered SQL files instead of editing
`schema.sql`, so the Sprint I schema stays untouched and each change is a separate, reviewable file.

`python -m database.init_db --reset` builds a new database and applies every migration.
`python -m database.init_db --migrate` applies only the migrations an existing database has not seen yet
(they are recorded in the `schema_migrations` table).

| Numbers | Owner |
|---|---|
| 001 – 009 | Hassane El Khatib (users, logs, notifications) |
| 010 – 019 | Yehia Afesh (assets, incidents, vulnerabilities) |
| 020 – 029 | Abdul Rahman Habbal (threats, reports, playbooks) |
