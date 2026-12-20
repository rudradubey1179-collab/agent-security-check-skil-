-- Hardened PostgreSQL reference schema for checkout, idempotency, coupons,
-- webhooks, outbox delivery, and tenant Row-Level Security (RLS).

CREATE TABLE products (
  id                uuid        PRIMARY KEY,
  tenant_id         uuid        NOT NULL,
  unit_price_minor  bigint      NOT NULL CHECK (unit_price_minor > 0),
  currency          char(3)     NOT NULL,
  stock             integer     NOT NULL CHECK (stock >= 0),
  is_active         boolean     NOT NULL DEFAULT true,
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_products_tenant_active ON products (tenant_id, id) WHERE is_active = true;

CREATE TABLE orders (
  id              uuid        PRIMARY KEY,
  tenant_id       uuid        NOT NULL,
  user_id         uuid        NOT NULL,
  status          text        NOT NULL CHECK (status IN ('PENDING', 'PAID', 'CANCELLED', 'REFUNDED')),
  subtotal_minor  bigint      NOT NULL CHECK (subtotal_minor >= 0),
  discount_minor  bigint      NOT NULL CHECK (discount_minor >= 0 AND discount_minor <= subtotal_minor),
  total_minor     bigint      NOT NULL CHECK (total_minor = subtotal_minor - discount_minor),
  refunded_minor  bigint      NOT NULL DEFAULT 0 CHECK (refunded_minor >= 0 AND refunded_minor <= total_minor),
  currency        char(3)     NOT NULL,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_orders_tenant_user_created ON orders (tenant_id, user_id, created_at DESC, id DESC);

CREATE TABLE coupons (
  id                  uuid        PRIMARY KEY,
  tenant_id           uuid        NOT NULL,
  code                text        NOT NULL CHECK (char_length(code) BETWEEN 3 AND 32),
  discount_bps        integer     NOT NULL CHECK (discount_bps BETWEEN 1 AND 10000),
  min_subtotal_minor  bigint      NOT NULL DEFAULT 0 CHECK (min_subtotal_minor >= 0),
  max_uses            integer     NOT NULL CHECK (max_uses > 0),
  used_count          integer     NOT NULL DEFAULT 0 CHECK (used_count >= 0 AND used_count <= max_uses),
  expires_at          timestamptz NOT NULL,
  UNIQUE (tenant_id, code)
);

CREATE TABLE coupon_redemptions (
  tenant_id   uuid        NOT NULL,
  coupon_id   uuid        NOT NULL REFERENCES coupons (id),
  user_id     uuid        NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, coupon_id, user_id)
);

CREATE TABLE idempotency_keys (
  tenant_id      uuid        NOT NULL,
  user_id        uuid        NOT NULL,
  idem_key       text        NOT NULL CHECK (char_length(idem_key) BETWEEN 8 AND 128),
  request_hash   bytea       NOT NULL CHECK (octet_length(request_hash) = 32),
  state          text        NOT NULL CHECK (state IN ('IN_PROGRESS', 'COMPLETED')),
  status_code    smallint    CHECK (status_code BETWEEN 100 AND 599),
  response_body  jsonb,
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, user_id, idem_key)
);
CREATE INDEX idx_idempotency_expires ON idempotency_keys (expires_at);

CREATE TABLE processed_webhooks (
  provider      text        NOT NULL,
  event_id      text        NOT NULL,
  processed_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (provider, event_id)
);

CREATE TABLE outbox_events (
  id            uuid        PRIMARY KEY,
  topic         text        NOT NULL,
  payload       jsonb       NOT NULL,
  attempts      smallint    NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  available_at  timestamptz NOT NULL DEFAULT now(),
  processed_at  timestamptz,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX idx_outbox_pending ON outbox_events (available_at) WHERE processed_at IS NULL;

-- Fail-closed tenant isolation via Row-Level Security (use non-BYPASSRLS app role)
ALTER TABLE products ENABLE ROW LEVEL SECURITY;
ALTER TABLE products FORCE ROW LEVEL SECURITY;
CREATE POLICY products_tenant_iso ON products
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
ALTER TABLE orders FORCE ROW LEVEL SECURITY;
CREATE POLICY orders_tenant_iso ON orders
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE coupons ENABLE ROW LEVEL SECURITY;
ALTER TABLE coupons FORCE ROW LEVEL SECURITY;
CREATE POLICY coupons_tenant_iso ON coupons
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE coupon_redemptions ENABLE ROW LEVEL SECURITY;
ALTER TABLE coupon_redemptions FORCE ROW LEVEL SECURITY;
CREATE POLICY coupon_redemptions_tenant_iso ON coupon_redemptions
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

ALTER TABLE idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE idempotency_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotency_keys_tenant_iso ON idempotency_keys
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);
