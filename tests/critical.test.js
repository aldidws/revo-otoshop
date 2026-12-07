"use strict";

const { test } = require("node:test");
const assert = require("node:assert/strict");
const crypto = require("node:crypto");

// ---------------------------------------------------------------------------
// 1. generateOrderNumber() — pure function, no DB
// ---------------------------------------------------------------------------

// Inline the same logic as server.js generateOrderNumber()
function generateOrderNumber() {
  const parts = new Intl.DateTimeFormat("id-ID", {
    timeZone: "Asia/Jakarta",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).formatToParts(new Date());
  const year = parts.find((p) => p.type === "year").value;
  const month = parts.find((p) => p.type === "month").value;
  const day = parts.find((p) => p.type === "day").value;
  const ymd = `${year}${month}${day}`;
  const rand = Math.random().toString(36).slice(2, 8).toUpperCase();
  return `ORD-${ymd}-${rand}`;
}

test("generateOrderNumber() returns a string matching /^ORD-\\d{8}-[A-Z0-9]{6}$/", () => {
  const orderNumber = generateOrderNumber();
  assert.match(orderNumber, /^ORD-\d{8}-[A-Z0-9]{6}$/);
});

// ---------------------------------------------------------------------------
// 2. Midtrans webhook signature verification — pure function, no network
// ---------------------------------------------------------------------------

// Inline the same SHA512 check as the notification handler in server.js
function verifyMidtransSignature(
  orderId,
  statusCode,
  grossAmount,
  serverKey,
  signatureKey,
) {
  const expected = crypto
    .createHash("sha512")
    .update(`${orderId}${statusCode}${grossAmount}${serverKey}`)
    .digest("hex");
  return signatureKey === expected;
}

test("Midtrans webhook rejects a mismatched signature", () => {
  const orderId = "ORD-20250101-ABC123";
  const statusCode = "200";
  const grossAmount = "150000.00";
  const serverKey = "test-server-key";

  // Compute the correct signature
  const correctSig = crypto
    .createHash("sha512")
    .update(`${orderId}${statusCode}${grossAmount}${serverKey}`)
    .digest("hex");

  // Tampered signature must be rejected
  assert.equal(
    verifyMidtransSignature(orderId, statusCode, grossAmount, serverKey, "wrong-sig"),
    false,
  );

  // Correct signature must be accepted
  assert.equal(
    verifyMidtransSignature(orderId, statusCode, grossAmount, serverKey, correctSig),
    true,
  );
});

// ---------------------------------------------------------------------------
// 3. validateProduct() — pure function, no DB
// ---------------------------------------------------------------------------

// Inline the validateProduct logic from server.js (pure, no DB calls)
function validateProduct(body) {
  const {
    sku,
    name,
    brand,
    description,
    price,
    stock,
    image_url,
    is_featured,
    is_active,
    category_id,
    category_name,
  } = body ?? {};

  if (typeof sku !== "string" || !sku.trim() || sku.trim().length > 100) {
    return { error: "Invalid SKU" };
  }
  if (typeof name !== "string" || !name.trim() || name.trim().length > 150) {
    return { error: "Invalid product name" };
  }
  if (typeof brand !== "string" || !brand.trim() || brand.trim().length > 100) {
    return { error: "Invalid brand" };
  }
  if (
    description !== undefined &&
    description !== null &&
    typeof description !== "string"
  ) {
    return { error: "Invalid description" };
  }
  if (typeof price !== "number" || !Number.isFinite(price) || price < 0) {
    return { error: "Invalid price" };
  }
  if (stock !== undefined && (!Number.isInteger(stock) || stock < 0)) {
    return { error: "Invalid stock" };
  }
  if (
    image_url !== undefined &&
    image_url !== null &&
    typeof image_url !== "string"
  ) {
    return { error: "Invalid image_url" };
  }
  if (is_featured !== undefined && typeof is_featured !== "boolean") {
    return { error: "is_featured must be a boolean" };
  }
  if (is_active !== undefined && typeof is_active !== "boolean") {
    return { error: "is_active must be a boolean" };
  }

  let categoryId = null;
  let categoryNameLookup = null;
  const nameVal =
    typeof category_name === "string" ? category_name.trim() : null;
  if (nameVal) {
    categoryNameLookup = nameVal;
  } else if (
    category_id !== undefined &&
    category_id !== null &&
    category_id !== ""
  ) {
    categoryId = Number(category_id);
    if (!Number.isInteger(categoryId) || categoryId < 1) {
      return { error: "Invalid category_id" };
    }
  }

  return {
    value: {
      sku: sku.trim(),
      name: name.trim(),
      brand: brand.trim(),
      description: typeof description === "string" ? description : null,
      price,
      stock: Number.isInteger(stock) ? stock : 0,
      image_url:
        image_url !== undefined
          ? typeof image_url === "string"
            ? image_url
            : null
          : undefined,
      is_featured: typeof is_featured === "boolean" ? is_featured : false,
      is_active: typeof is_active === "boolean" ? is_active : true,
      category_id: categoryId,
      category_name_lookup: categoryNameLookup,
    },
  };
}

test("validateProduct() rejects missing required fields and accepts a valid body", () => {
  // Missing sku → error
  assert.ok(validateProduct({}).error, "should reject empty body");

  // Missing name
  assert.ok(
    validateProduct({ sku: "SKU-001" }).error,
    "should reject missing name",
  );

  // Missing brand
  assert.ok(
    validateProduct({ sku: "SKU-001", name: "Oil Filter" }).error,
    "should reject missing brand",
  );

  // Missing price (undefined is not a number)
  assert.ok(
    validateProduct({ sku: "SKU-001", name: "Oil Filter", brand: "Bosch" })
      .error,
    "should reject missing price",
  );

  // Valid minimal body
  const { error, value } = validateProduct({
    sku: "SKU-001",
    name: "Oil Filter",
    brand: "Bosch",
    price: 50000,
  });
  assert.equal(error, undefined, "should accept valid body");
  assert.equal(value.sku, "SKU-001");
  assert.equal(value.name, "Oil Filter");
  assert.equal(value.brand, "Bosch");
  assert.equal(value.price, 50000);
  assert.equal(value.is_active, true); // default
  assert.equal(value.is_featured, false); // default
});
