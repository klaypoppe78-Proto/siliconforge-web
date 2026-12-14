-- Silicon Forge Licensing & Seat Management D1 Schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS device_seats (
  email TEXT NOT NULL,
  device_id TEXT NOT NULL,
  hostname TEXT NOT NULL DEFAULT 'Unknown PC',
  os TEXT NOT NULL DEFAULT 'desktop',
  app_version TEXT NOT NULL DEFAULT '',
  google_sub TEXT NOT NULL DEFAULT '',
  activated_at TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  PRIMARY KEY (email, device_id)
);

CREATE INDEX IF NOT EXISTS idx_device_seats_email ON device_seats (email, last_seen DESC);

-- Optional manual or comped license grants checked alongside Stripe live purchases
CREATE TABLE IF NOT EXISTS entitlement_overrides (
  email TEXT PRIMARY KEY,
  product TEXT NOT NULL DEFAULT 'billet',
  tier TEXT NOT NULL CHECK (tier IN ('pro', 'plus', 'free')),
  term TEXT NOT NULL CHECK (term IN ('lifetime', 'annual', 'monthly')),
  seats INTEGER NOT NULL DEFAULT 3,
  expires TEXT,
  note TEXT,
  updated_at TEXT NOT NULL
);
