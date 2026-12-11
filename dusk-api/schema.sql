CREATE TABLE IF NOT EXISTS keys (
  key        TEXT PRIMARY KEY,
  hwid       TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked    INTEGER NOT NULL DEFAULT 0,
  last_seen  INTEGER
);

CREATE INDEX IF NOT EXISTS idx_keys_hwid ON keys(hwid);