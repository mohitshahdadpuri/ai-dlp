-- Seeds a FileMetaData table so `--db-path` has an ID to resolve.
-- The scanner creates FileCategoryDetails itself; FileMetaData is assumed
-- to already exist in production, so we create it here for testing.
--
--   sqlite3 test.db < seed-db.sql
--
-- FilePath must match EXACTLY what you pass on the command line -- the lookup
-- is a literal string compare, so ./sample.txt and sample.txt are different.

CREATE TABLE IF NOT EXISTS FileMetaData (
    ID             INTEGER PRIMARY KEY AUTOINCREMENT,
    FilePath       TEXT NOT NULL,
    UploadPriority INTEGER NOT NULL DEFAULT 0
);

DELETE FROM FileMetaData;
INSERT INTO FileMetaData (FilePath, UploadPriority) VALUES
    ('sample-sensitive.txt', 0),
    ('sample-clean.txt',     0),
    ('sample-invoice.pdf',   0),
    ('sample-scanned.pdf',   0),
    ('sample-payslip.png',   0);
