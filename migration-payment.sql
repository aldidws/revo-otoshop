-- Migration: add payment columns to orders table
-- Run once on existing databases:
--   psql "$DATABASE_URL" -f migration-payment.sql

ALTER TABLE orders
  ADD COLUMN IF NOT EXISTS snap_token  text,
  ADD COLUMN IF NOT EXISTS payment_url text;
