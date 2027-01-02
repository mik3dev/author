-- May read the audit log, the apps and the users. Next to `is_admin`: a user can have both.
ALTER TABLE users ADD COLUMN is_auditor boolean NOT NULL DEFAULT false;
