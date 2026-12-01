-- =============================================================
-- Revo OtoShop — Full Database Schema
-- =============================================================
-- Jalankan file ini sekali ke database baru (kosong).
-- Semua perintah pakai IF NOT EXISTS, aman dijalankan ulang.
--
-- Urutan eksekusi:
--   psql "$DATABASE_URL" -f schema.sql
--
-- Tabel yang dibuat (urut sesuai dependency FK):
--   1. users
--   2. categories
--   3. products
--   4. product_fitments
--   5. orders
--   6. order_items
--   7. cart_items
-- =============================================================


-- -------------------------------------------------------------
-- 1. users
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
  id         bigserial PRIMARY KEY,
  name       varchar(100)  NOT NULL,
  email      varchar(255)  NOT NULL UNIQUE,
  password   text          NOT NULL,
  role       varchar(20)   NOT NULL DEFAULT 'customer',
  created_at timestamptz   NOT NULL DEFAULT now()
);


-- -------------------------------------------------------------
-- 2. categories
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS categories (
  id          bigserial PRIMARY KEY,
  name        varchar(100)  NOT NULL UNIQUE,
  slug        varchar(120)  NOT NULL UNIQUE,
  description text,
  image_url   text,
  is_active   boolean       NOT NULL DEFAULT true,
  created_at  timestamptz   NOT NULL DEFAULT now()
);


-- -------------------------------------------------------------
-- 3. products
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS products (
  id          bigserial PRIMARY KEY,
  sku         varchar(100)   NOT NULL UNIQUE,
  name        varchar(150)   NOT NULL,
  brand       varchar(100)   NOT NULL,
  description text,
  price       numeric(12, 2) NOT NULL CHECK (price >= 0),
  stock       int            NOT NULL DEFAULT 0 CHECK (stock >= 0),
  image_url   text,
  is_featured boolean        NOT NULL DEFAULT false,
  is_active   boolean        NOT NULL DEFAULT true,
  category_id bigint         REFERENCES categories(id) ON DELETE SET NULL,
  created_at  timestamptz    NOT NULL DEFAULT now(),
  updated_at  timestamptz    NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_products_category ON products (category_id);
CREATE INDEX IF NOT EXISTS idx_products_sku      ON products (sku);


-- -------------------------------------------------------------
-- 4. product_fitments  (vehicle compatibility)
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS product_fitments (
  id         bigserial PRIMARY KEY,
  product_id bigint NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  brand      text   NOT NULL,
  series     text,
  model      text,
  engine     text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_fitments_product ON product_fitments (product_id);


-- -------------------------------------------------------------
-- 5. orders
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS orders (
  id                   bigserial PRIMARY KEY,
  order_number         varchar(50)    NOT NULL UNIQUE,
  user_id              bigint         NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  status               varchar(20)    NOT NULL DEFAULT 'pending',
  subtotal             numeric(12, 2) NOT NULL DEFAULT 0,
  shipping_cost        numeric(12, 2) NOT NULL DEFAULT 0,
  discount             numeric(12, 2) NOT NULL DEFAULT 0,
  total                numeric(12, 2) NOT NULL DEFAULT 0,
  recipient_name       text           NOT NULL,
  recipient_phone      text           NOT NULL,
  shipping_address     text           NOT NULL,
  shipping_city        text           NOT NULL,
  shipping_province    text           NOT NULL,
  shipping_postal_code text           NOT NULL,
  customer_note        text,
  created_at           timestamptz    NOT NULL DEFAULT now(),
  updated_at           timestamptz    NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_orders_user   ON orders (user_id);
CREATE INDEX IF NOT EXISTS idx_orders_status ON orders (status);


-- -------------------------------------------------------------
-- 6. order_items
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS order_items (
  id           bigserial PRIMARY KEY,
  order_id     bigint         NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
  product_id   bigint         REFERENCES products(id) ON DELETE SET NULL,
  product_name text           NOT NULL,
  product_sku  text           NOT NULL,
  unit_price   numeric(12, 2) NOT NULL,
  quantity     int            NOT NULL CHECK (quantity > 0),
  line_total   numeric(12, 2) NOT NULL,
  created_at   timestamptz    NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_order_items_order   ON order_items (order_id);
CREATE INDEX IF NOT EXISTS idx_order_items_product ON order_items (product_id);


-- -------------------------------------------------------------
-- 7. cart_items
-- -------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cart_items (
  id         bigserial PRIMARY KEY,
  user_id    bigint NOT NULL REFERENCES users(id)    ON DELETE CASCADE,
  product_id bigint NOT NULL REFERENCES products(id) ON DELETE CASCADE,
  quantity   int    NOT NULL DEFAULT 1 CHECK (quantity > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (user_id, product_id)
);

CREATE INDEX IF NOT EXISTS idx_cart_user ON cart_items (user_id);


-- =============================================================
-- Selesai. Semua tabel dan index sudah siap.
-- =============================================================
