CREATE TABLE IF NOT EXISTS keys (
  key         TEXT PRIMARY KEY,
  hwid        TEXT,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  revoked     INTEGER NOT NULL DEFAULT 0,
  last_seen   INTEGER,
  owner_id    INTEGER,
  attested    TEXT,
  reset_at    INTEGER,
  reset_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_keys_hwid ON keys(hwid);

-- meta.sha256 is the SHA-256 of the whole package.zip (the launcher verifies the
-- download against it). builds.sha below is the .text-section hash used for attest.
-- Two different hashes - do not cross them.
CREATE TABLE IF NOT EXISTS meta (
  k      TEXT PRIMARY KEY,
  v      TEXT NOT NULL,
  sha256 TEXT NOT NULL
);

-- Registered module builds. sha = SHA-256 of the shipped Dusk.exe .text.
CREATE TABLE IF NOT EXISTS builds (
  sha        TEXT PRIMARY KEY,
  v          TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  active     INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS throttle (
  bucket       TEXT    NOT NULL,
  window_start INTEGER NOT NULL,
  hits         INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (bucket, window_start)
);

CREATE INDEX IF NOT EXISTS idx_throttle_window ON throttle(window_start);
