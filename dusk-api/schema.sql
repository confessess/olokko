CREATE TABLE IF NOT EXISTS keys (
  key        TEXT PRIMARY KEY,
  hwid       TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked    INTEGER NOT NULL DEFAULT 0,
  last_seen  INTEGER,
  owner_id   INTEGER
);

CREATE INDEX IF NOT EXISTS idx_keys_hwid ON keys(hwid);

CREATE TABLE IF NOT EXISTS meta (
  k      TEXT PRIMARY KEY,
  v      TEXT NOT NULL,
  sha256 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS throttle (
  bucket       TEXT    NOT NULL,
  window_start INTEGER NOT NULL,
  hits         INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
);

CREATE INDEX IF NOT EXISTS idx_throttle_window ON throttle(window_start);