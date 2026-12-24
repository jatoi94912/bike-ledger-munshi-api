/**
 * Bike Ledger Pro — "The Munshi" 24/7 Backend API
 *
 * Security Invariants:
 * - ONE backend API serves ALL shopkeepers; strict shop_id isolation per API key.
 * - Muse calls ONLY this API (never connects to Firebase directly).
 * - API keys are verified ONLY by SHA-256 hash stored in Firestore (never plain text).
 * - Permissions: ENTRY_AND_REPORT or REPORT_ONLY.
 * - ZERO DELETE endpoints anywhere. Corrections create tracked reversal entries.
 * - Every write produces an immutable Audit Log entry with actor/partner/old/new values.
 */
require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const admin = require("firebase-admin");

const app = express();
app.use(helmet());
app.use(express.json({ limit: "1mb" }));

const allowedOrigins = (process.env.ALLOWED_ORIGINS || "")
  .split(",")
  .map((o) => o.trim())
  .filter(Boolean);
app.use(
  cors({
    origin: allowedOrigins.length > 0 ? allowedOrigins : false,
  })
);

app.use(
  rateLimit({
    windowMs: 60 * 1000,
    max: 60,
    standardHeaders: true,
    legacyHeaders: false,
    message: { success: false, message: "Too many requests, try again shortly.", data: null },
  })
);

// --- FIREBASE ADMIN INIT (Named Database ID) ---
if (!process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
  console.warn("⚠️ FIREBASE_SERVICE_ACCOUNT_JSON is not set yet. Set it in Render/Koyeb env vars before handling live API calls.");
} else {
  const serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON);
  admin.initializeApp({
    credential: admin.credential.cert(serviceAccount),
  });
}

const DATABASE_ID = process.env.FIRESTORE_DATABASE_ID || "ai-studio-android-bikeledg-9559585e-abd8-477b-8779-5e4ed908d8f4";
const getDb = () => {
  const { getFirestore } = require("firebase-admin/firestore");
  return getFirestore(admin.app(), DATABASE_ID);
};

const sha256 = (raw) => crypto.createHash("sha256").update(String(raw)).digest("hex");
const todayKey = () => new Date().toISOString().slice(0, 10);
const serverNow = () => admin.firestore.FieldValue.serverTimestamp();
const ok = (res, message, data = null, status = 200) =>
  res.status(status).json({ success: true, message, data });
const fail = (res, message, status = 400) =>
  res.status(status).json({ success: false, message, data: null });

// --- PUBLIC HEALTH CHECK (For Render/Koyeb & UptimeRobot free keep-awake ping) ---
app.get("/api/health", (_req, res) => {
  ok(res, "Munshi API is online 24/7", { status: "ok", time: new Date().toISOString() });
});

// --- API KEY AUTH MIDDLEWARE (SHA-256 Lookup + Shop Isolation) ---
async function requireApiKey(req, res, next) {
  try {
    const rawKey = req.header("x-api-key");
    if (!rawKey || typeof rawKey !== "string" || rawKey.length < 16) {
      return fail(res, "Missing or invalid x-api-key header.", 401);
    }
    const db = getDb();
    const hash = sha256(rawKey.trim());
    const shopCodeHeader = String(req.header("x-shop-id") || req.query.shop_id || "").trim().toUpperCase();

    let keyDoc = null;
    let keyData = null;
    let shopDoc = null;

    if (shopCodeHeader) {
      // Direct shop lookup avoids requiring a Firestore collection-group index
      const shopSnap = await db.collection("shops").where("shopCode", "==", shopCodeHeader).limit(1).get();
      if (shopSnap.empty) {
        return fail(res, "Shop ID not found.", 404);
      }
      shopDoc = shopSnap.docs[0];
      const keySnap = await shopDoc.ref.collection("apiKeys").where("keyHash", "==", hash).limit(1).get();
      if (keySnap.empty) {
        return fail(res, "API key not recognized for this shop.", 401);
      }
      keyDoc = keySnap.docs[0];
      keyData = keyDoc.data();
    } else {
      const snap = await db.collectionGroup("apiKeys").where("keyHash", "==", hash).limit(1).get();
      if (snap.empty) {
        return fail(res, "API key not recognized.", 401);
      }
      keyDoc = snap.docs[0];
      keyData = keyDoc.data();
      shopDoc = await db.collection("shops").doc(keyData.shopId).get();
    }

    if (keyData.revoked === true) {
      return fail(res, "API key has been revoked by shop owner.", 403);
    }
    if (!shopDoc.exists || shopDoc.data().enabled === false) {
      return fail(res, "Shop is disabled or not found.", 403);
    }

    req.shopCtx = {
      shopId: keyData.shopId,
      shop: shopDoc.data(),
      ownerUid: keyData.ownerUid,
      memberUids: keyData.memberUids || [keyData.ownerUid],
      keyId: keyDoc.id,
      partnerName: keyData.partnerName || "Partner",
      permission: keyData.permission || "REPORT_ONLY",
    };

    // Update lastUsedAt and mark shop museConnected = true for Step 3 of "Connect with Muse"
    await Promise.all([
      keyDoc.ref.update({ lastUsedAt: serverNow(), updatedAt: serverNow() }),
      shopDoc.ref.update({ museConnected: true, lastMuseCallAt: serverNow(), updatedAt: serverNow() }),
    ]);

    return next();
  } catch (err) {
    console.error("Auth error:", err);
    if (err && err.code === 9) {
      return fail(
        res,
        "Firestore collection-group index missing for apiKeys.keyHash. Pass header 'x-shop-id: SHOP-XXX' or enable the single-field collection-group index in Firebase Console.",
        500
      );
    }
    return fail(res, "Authentication check failed.", 500);
  }
}

function requireWritePermission(req, res, next) {
  if (req.shopCtx.permission !== "ENTRY_AND_REPORT") {
    return fail(res, "This API key is report-only. Write access denied.", 403);
  }
  return next();
}

async function writeAudit(db, ctx, action, summary, oldValue = "", newValue = "") {
  await db.collection("shops").doc(ctx.shopId).collection("auditLogs").add({
    shopId: ctx.shopId,
    ownerUid: ctx.ownerUid,
    memberUids: ctx.memberUids,
    actor: `Muse (${ctx.partnerName})`,
    action,
    summary: String(summary).slice(0, 300),
    oldValue: String(oldValue).slice(0, 500),
    newValue: String(newValue).slice(0, 500),
    createdAt: serverNow(),
  });
}

// Authenticated test endpoint for Step 3 ("Connect with Muse")
app.get("/api/status", requireApiKey, (req, res) => {
  ok(res, "Connected to Bike Ledger Pro", {
    shop_id: req.shopCtx.shop.shopCode,
    shop_name: req.shopCtx.shop.name,
    partner: req.shopCtx.partnerName,
    permission: req.shopCtx.permission,
    muse_connected: true,
  });
});

// 1. GET /api/customers?search=Ahmed
app.get("/api/customers", requireApiKey, async (req, res) => {
  try {
    const db = getDb();
    const search = String(req.query.search || "").trim().toLowerCase();
    const snap = await db.collection("shops").doc(req.shopCtx.shopId).collection("customers").get();
    const list = snap.docs
      .map((d) => ({ id: d.id, ...d.data() }))
      .filter((c) => {
        if (!search) return true;
        return (
          String(c.name || "").toLowerCase().includes(search) ||
          String(c.khataNo || "").toLowerCase().includes(search) ||
          String(c.phone || "").toLowerCase().includes(search) ||
          String(c.bikeRegNo || "").toLowerCase().includes(search)
        );
      })
      .map((c) => ({
        khata_no: c.khataNo,
        name: c.name,
        father_name: c.fatherName || "",
        phone: c.phone,
        bike_no: c.bikeRegNo || "",
        bike_model: c.bikeLabel || "",
        balance: c.remainingBalance || 0,
        monthly_installment: c.monthlyInstallment || 0,
        next_due: `Day ${c.dueDay || 10}`,
        status: c.status,
      }));
    ok(res, `Found ${list.length} customer(s)`, list);
  } catch (err) {
    console.error(err);
    fail(res, "Failed to fetch customers", 500);
  }
});

// 2. POST /api/customers
app.post("/api/customers", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { name, father_name = "", phone, cnic = "", address = "", guarantor_name = "", guarantor_phone = "", total_price = 0, advance = 0, total_months = 12, due_day = 10, bike_label = "", bike_reg_no = "" } = req.body || {};
    if (!name || !phone) return fail(res, "name and phone are required");
    const db = getDb();
    const shopRef = db.collection("shops").doc(req.shopCtx.shopId);
    const khataNo = await db.runTransaction(async (tx) => {
      const sDoc = await tx.get(shopRef);
      const seq = sDoc.data().nextKhataSeq || 1;
      const code = `KH-${String(seq).padStart(4, "0")}`;
      const price = Math.max(0, Number(total_price) || 0);
      const adv = Math.max(0, Math.min(price, Number(advance) || 0));
      const rem = price - adv;
      const months = Math.max(1, Math.min(120, Number(total_months) || 12));
      tx.set(shopRef.collection("customers").doc(), {
        shopId: req.shopCtx.shopId,
        ownerUid: req.shopCtx.ownerUid,
        memberUids: req.shopCtx.memberUids,
        khataNo: code,
        name: String(name).slice(0, 100),
        fatherName: String(father_name).slice(0, 100),
        phone: String(phone).slice(0, 32),
        cnic: String(cnic).slice(0, 32),
        address: String(address).slice(0, 240),
        guarantorName: String(guarantor_name).slice(0, 100),
        guarantorPhone: String(guarantor_phone).slice(0, 32),
        bikeLabel: String(bike_label).slice(0, 120),
        bikeRegNo: String(bike_reg_no).slice(0, 40),
        totalPrice: price,
        advance: adv,
        paidTotal: adv,
        remainingBalance: rem,
        monthlyInstallment: Math.ceil(rem / months),
        dueDay: Math.max(1, Math.min(31, Number(due_day) || 10)),
        totalMonths: months,
        status: rem === 0 ? "COMPLETED" : "ACTIVE",
        createdAt: serverNow(),
        updatedAt: serverNow(),
      });
      tx.update(shopRef, { nextKhataSeq: seq + 1, updatedAt: serverNow() });
      return code;
    });
    await writeAudit(db, req.shopCtx, "API_CREATE_CUSTOMER", `Created ${khataNo} (${name})`, "", khataNo);
    ok(res, "Customer created", { khata_no: khataNo }, 201);
  } catch (err) {
    console.error(err);
    fail(res, "Failed to create customer", 500);
  }
});

// 3. POST /api/bikes
app.post("/api/bikes", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { brand, model, reg_no = "", engine_no = "", chassis_no = "", purchase_price, seller_name = "", seller_phone = "", docs_received = false } = req.body || {};
    if (!brand || !model || !Number.isFinite(Number(purchase_price))) {
      return fail(res, "brand, model and numeric purchase_price are required");
    }
    const db = getDb();
    const ref = await db.collection("shops").doc(req.shopCtx.shopId).collection("bikes").add({
      shopId: req.shopCtx.shopId,
      ownerUid: req.shopCtx.ownerUid,
      memberUids: req.shopCtx.memberUids,
      brand: String(brand).slice(0, 60),
      model: String(model).slice(0, 80),
      regNo: String(reg_no).slice(0, 40),
      engineNo: String(engine_no).slice(0, 60),
      chassisNo: String(chassis_no).slice(0, 60),
      purchasePrice: Math.max(0, Math.round(Number(purchase_price))),
      expenseAmount: 0,
      salePrice: 0,
      profit: 0,
      purchaseDate: todayKey(),
      sellerName: String(seller_name).slice(0, 100),
      sellerPhone: String(seller_phone).slice(0, 32),
      docsReceived: Boolean(docs_received),
      status: "IN_STOCK",
      createdAt: serverNow(),
      updatedAt: serverNow(),
    });
    await writeAudit(db, req.shopCtx, "API_ADD_BIKE", `Added ${brand} ${model} ${reg_no}`, "", String(purchase_price));
    ok(res, "Bike added to stock", { bike_id: ref.id }, 201);
  } catch (err) {
    console.error(err);
    fail(res, "Failed to add bike", 500);
  }
});

// 4. GET /api/bikes?status=in_stock
app.get("/api/bikes", requireApiKey, async (req, res) => {
  try {
    const db = getDb();
    const statusFilter = String(req.query.status || "").trim().toUpperCase();
    let q = db.collection("shops").doc(req.shopCtx.shopId).collection("bikes");
    if (statusFilter) q = q.where("status", "==", statusFilter);
    const snap = await q.get();
    const data = snap.docs.map((d) => ({ bike_id: d.id, ...d.data() }));
    ok(res, `Found ${data.length} bike(s)`, data);
  } catch (err) {
    console.error(err);
    fail(res, "Failed to fetch bikes", 500);
  }
});

// 5. POST /api/sales (Atomic installment sale: roznamcha + khata + stock + profit)
app.post("/api/sales", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { bike_id, customer_name, phone, total_price, advance = 0, total_months = 12, due_day = 10, channel = "CASH", cash_profit = 0 } = req.body || {};
    if (!customer_name || !phone || !Number(total_price)) {
      return fail(res, "customer_name, phone, and total_price are required");
    }
    const db = getDb();
    const shopRef = db.collection("shops").doc(req.shopCtx.shopId);
    const result = await db.runTransaction(async (tx) => {
      const sDoc = await tx.get(shopRef);
      const khataSeq = sDoc.data().nextKhataSeq || 1;
      const rcpSeq = sDoc.data().nextReceiptSeq || 1;
      const khataNo = `KH-${String(khataSeq).padStart(4, "0")}`;
      const receiptNo = `RCP-${String(rcpSeq).padStart(5, "0")}`;
      const price = Math.round(Number(total_price));
      const adv = Math.max(0, Math.min(price, Math.round(Number(advance) || 0)));
      const rem = price - adv;
      const months = Math.max(1, Math.min(120, Number(total_months) || 12));
      const explicitCashProfit = Math.max(0, Math.round(Number(cash_profit) || 0));

      let bikeLabel = "";
      let bikeRegNo = "";
      if (bike_id) {
        const bRef = shopRef.collection("bikes").doc(String(bike_id));
        const bDoc = await tx.get(bRef);
        if (!bDoc.exists || bDoc.data().status !== "IN_STOCK") {
          throw new Error("Bike not found or not IN_STOCK");
        }
        const bData = bDoc.data();
        bikeLabel = `${bData.brand} ${bData.model}`;
        bikeRegNo = bData.regNo || "";
        const profit = price - (bData.purchasePrice || 0) - (bData.expenseAmount || 0);
        tx.update(bRef, { status: "SOLD_INSTALLMENT", salePrice: price, profit, cashProfit: explicitCashProfit, updatedAt: serverNow() });
      }

      const cRef = shopRef.collection("customers").doc();
      tx.set(cRef, {
        shopId: req.shopCtx.shopId,
        ownerUid: req.shopCtx.ownerUid,
        memberUids: req.shopCtx.memberUids,
        khataNo,
        name: String(customer_name).slice(0, 100),
        phone: String(phone).slice(0, 32),
        bikeId: bike_id || "",
        bikeLabel,
        bikeRegNo,
        totalPrice: price,
        advance: adv,
        paidTotal: adv,
        remainingBalance: rem,
        monthlyInstallment: Math.ceil(rem / months),
        dueDay: Math.max(1, Math.min(31, Number(due_day) || 10)),
        totalMonths: months,
        cashProfit: explicitCashProfit,
        status: rem === 0 ? "COMPLETED" : "ACTIVE",
        createdAt: serverNow(),
        updatedAt: serverNow(),
      });

      if (adv > 0) {
        const ch = String(channel).toUpperCase();
        tx.set(shopRef.collection("transactions").doc(), {
          shopId: req.shopCtx.shopId,
          ownerUid: req.shopCtx.ownerUid,
          memberUids: req.shopCtx.memberUids,
          direction: "IN",
          category: "SELL_INSTALLMENT",
          amount: adv,
          splitCash: ch === "CASH" ? adv : 0,
          splitJazzCash: ch === "JAZZCASH" ? adv : 0,
          splitEasyPaisa: ch === "EASYPAISA" ? adv : 0,
          splitBank: ch === "BANK" ? adv : 0,
          splitRaast: ch === "RAAST" ? adv : 0,
          khataId: cRef.id,
          khataNo,
          customerName: customer_name,
          bikeId: bike_id || "",
          receiptNo,
          note: `Atomic installment sale ${khataNo}`,
          dateKey: todayKey(),
          correctionEntry: false,
          recordedBy: `Muse (${req.shopCtx.partnerName})`,
          createdAt: serverNow(),
        });
      }

      tx.update(shopRef, {
        nextKhataSeq: khataSeq + 1,
        nextReceiptSeq: adv > 0 ? rcpSeq + 1 : rcpSeq,
        updatedAt: serverNow(),
      });
      return { khata_no: khataNo, receipt_no: adv > 0 ? receiptNo : null, balance_after: rem };
    });
    await writeAudit(db, req.shopCtx, "API_INSTALLMENT_SALE", `Opened ${result.khata_no} for ${customer_name}`, "", String(total_price));
    ok(res, "Atomic installment sale recorded", result, 201);
  } catch (err) {
    fail(res, err.message || "Sale failed", 400);
  }
});

// 6. POST /api/payments (REQUIRES khata_no, unique transaction_id to block duplicates, rejects amount > balance)
app.post("/api/payments", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { khata_no, amount, transaction_id, channel = "CASH", note = "Installment payment" } = req.body || {};
    if (!khata_no) return fail(res, "khata_no is REQUIRED (never accept payment by name alone).");
    if (!transaction_id) return fail(res, "transaction_id is REQUIRED for duplicate protection.");
    const amt = Math.round(Number(amount));
    if (!amt || amt <= 0) return fail(res, "amount must be a positive number.");

    const db = getDb();
    const shopRef = db.collection("shops").doc(req.shopCtx.shopId);
    const idempRef = shopRef.collection("idempotency").doc(sha256(transaction_id));
    const existingIdemp = await idempRef.get();
    if (existingIdemp.exists) {
      return fail(res, "Duplicate transaction_id detected. Payment already recorded.", 409);
    }

    const custSnap = await shopRef.collection("customers").where("khataNo", "==", String(khata_no)).limit(1).get();
    if (custSnap.empty) return fail(res, `Customer with khata_no ${khata_no} not found.`, 404);
    const custRef = custSnap.docs[0].ref;

    const result = await db.runTransaction(async (tx) => {
      const cDoc = await tx.get(custRef);
      const sDoc = await tx.get(shopRef);
      const cData = cDoc.data();
      if (amt > (cData.remainingBalance || 0)) {
        throw new Error(`Amount (${amt}) exceeds remaining baqaya (${cData.remainingBalance}).`);
      }
      const newPaid = (cData.paidTotal || 0) + amt;
      const newRem = (cData.remainingBalance || 0) - amt;
      const rcpSeq = sDoc.data().nextReceiptSeq || 1;
      const receiptNo = `RCP-${String(rcpSeq).padStart(5, "0")}`;
      const ch = String(channel).toUpperCase();

      tx.update(custRef, {
        paidTotal: newPaid,
        remainingBalance: newRem,
        status: newRem === 0 ? "COMPLETED" : cData.status,
        updatedAt: serverNow(),
      });
      tx.set(shopRef.collection("transactions").doc(), {
        shopId: req.shopCtx.shopId,
        ownerUid: req.shopCtx.ownerUid,
        memberUids: req.shopCtx.memberUids,
        direction: "IN",
        category: "RECOVERY",
        amount: amt,
        splitCash: ch === "CASH" ? amt : 0,
        splitJazzCash: ch === "JAZZCASH" ? amt : 0,
        splitEasyPaisa: ch === "EASYPAISA" ? amt : 0,
        splitBank: ch === "BANK" ? amt : 0,
        splitRaast: ch === "RAAST" ? amt : 0,
        khataId: custRef.id,
        khataNo: cData.khataNo,
        customerName: cData.name,
        receiptNo,
        note: String(note).slice(0, 300),
        dateKey: todayKey(),
        correctionEntry: false,
        recordedBy: `Muse (${req.shopCtx.partnerName})`,
        createdAt: serverNow(),
      });
      tx.set(idempRef, { transactionId: String(transaction_id), receiptNo, createdAt: serverNow() });
      tx.update(shopRef, { nextReceiptSeq: rcpSeq + 1, updatedAt: serverNow() });
      return {
        paid: amt,
        balance_after: newRem,
        next_due: newRem === 0 ? null : `Day ${cData.dueDay || 10}`,
        receipt_no: receiptNo,
        old_balance: cData.remainingBalance,
      };
    });

    await writeAudit(
      db,
      req.shopCtx,
      "API_PAYMENT",
      `Recovery ${amt} on ${khata_no} (${result.receipt_no})`,
      String(result.old_balance),
      String(result.balance_after)
    );
    ok(res, "Payment recorded", result, 201);
  } catch (err) {
    fail(res, err.message || "Payment failed", 400);
  }
});

// 7. GET /api/dues?date=YYYY-MM-DD
app.get("/api/dues", requireApiKey, async (req, res) => {
  try {
    const db = getDb();
    const targetDate = String(req.query.date || todayKey());
    const day = Number(targetDate.slice(8, 10)) || new Date().getDate();
    const snap = await db.collection("shops").doc(req.shopCtx.shopId).collection("customers").get();
    const dues = snap.docs
      .map((d) => d.data())
      .filter((c) => (c.remainingBalance || 0) > 0)
      .map((c) => ({
        khata_no: c.khataNo,
        name: c.name,
        phone: c.phone,
        monthly_installment: c.monthlyInstallment || 0,
        remaining_balance: c.remainingBalance || 0,
        due_day: c.dueDay || 10,
        status: (c.dueDay || 10) < day ? "OVERDUE" : "DUE_TODAY",
      }));
    ok(res, `Dues for ${targetDate}`, dues);
  } catch (err) {
    console.error(err);
    fail(res, "Failed to compute dues", 500);
  }
});

// 8. GET /api/report?from=&to=
app.get("/api/report", requireApiKey, async (req, res) => {
  try {
    const db = getDb();
    const from = String(req.query.from || "2000-01-01");
    const to = String(req.query.to || todayKey());
    const shopRef = db.collection("shops").doc(req.shopCtx.shopId);
    const [txSnap, custSnap, bikeSnap] = await Promise.all([
      shopRef.collection("transactions").get(),
      shopRef.collection("customers").get(),
      shopRef.collection("bikes").get(),
    ]);
    let recovery = 0, sales = 0, expenses = 0;
    txSnap.docs.forEach((d) => {
      const t = d.data();
      if (t.dateKey < from || t.dateKey > to) return;
      if (t.direction === "IN" && t.category === "RECOVERY") recovery += t.amount || 0;
      if (t.direction === "IN" && (t.category === "SELL_CASH" || t.category === "SELL_INSTALLMENT")) sales += t.amount || 0;
      if (t.direction === "OUT" && t.category === "SHOWROOM_EXPENSE") expenses += t.amount || 0;
    });
    const totalBaqaya = custSnap.docs.reduce((acc, d) => acc + (d.data().remainingBalance || 0), 0);
    const totalProfit = bikeSnap.docs.reduce((acc, d) => acc + (d.data().profit || 0), 0);
    const cashBikeProfit = bikeSnap.docs.reduce((acc, d) => {
      const b = d.data();
      if (b.status === "SOLD_CASH") return acc + Math.max(0, (b.salePrice || 0) - (b.purchasePrice || 0));
      if (b.status === "SOLD_INSTALLMENT") return acc + Math.max(0, b.cashProfit || 0);
      return acc;
    }, 0);
    const manualCashProfit = custSnap.docs.reduce((acc, d) => {
      const c = d.data();
      return !c.bikeId ? acc + Math.max(0, c.cashProfit || 0) : acc;
    }, 0);
    ok(res, "Report generated", { from, to, recovery, sales, expenses, profit: totalProfit, type_c_cash_profit: cashBikeProfit + manualCashProfit, total_baqaya: totalBaqaya });
  } catch (err) {
    console.error(err);
    fail(res, "Failed to generate report", 500);
  }
});

// 9. POST /api/expenses
app.post("/api/expenses", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { amount, note = "Showroom expense", channel = "CASH" } = req.body || {};
    const amt = Math.round(Number(amount));
    if (!amt || amt <= 0) return fail(res, "Positive numeric amount required");
    const db = getDb();
    const ch = String(channel).toUpperCase();
    const ref = await db.collection("shops").doc(req.shopCtx.shopId).collection("transactions").add({
      shopId: req.shopCtx.shopId,
      ownerUid: req.shopCtx.ownerUid,
      memberUids: req.shopCtx.memberUids,
      direction: "OUT",
      category: "SHOWROOM_EXPENSE",
      amount: amt,
      splitCash: ch === "CASH" ? amt : 0,
      splitJazzCash: ch === "JAZZCASH" ? amt : 0,
      splitEasyPaisa: ch === "EASYPAISA" ? amt : 0,
      splitBank: ch === "BANK" ? amt : 0,
      splitRaast: ch === "RAAST" ? amt : 0,
      note: String(note).slice(0, 300),
      dateKey: todayKey(),
      correctionEntry: false,
      recordedBy: `Muse (${req.shopCtx.partnerName})`,
      createdAt: serverNow(),
    });
    await writeAudit(db, req.shopCtx, "API_EXPENSE", `${note} (${amt})`, "", String(amt));
    ok(res, "Expense recorded", { tx_id: ref.id }, 201);
  } catch (err) {
    fail(res, "Failed to save expense", 500);
  }
});

// 10. POST /api/partner-drawings
app.post("/api/partner-drawings", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { partner_id, amount, note = "Partner withdrawal", channel = "CASH" } = req.body || {};
    const amt = Math.round(Number(amount));
    if (!partner_id || !amt || amt <= 0) return fail(res, "partner_id and positive amount required");
    const db = getDb();
    const shopRef = db.collection("shops").doc(req.shopCtx.shopId);
    const ch = String(channel).toUpperCase();
    const batch = db.batch();
    batch.update(shopRef.collection("partners").doc(String(partner_id)), {
      drawingsTotal: admin.firestore.FieldValue.increment(amt),
      updatedAt: serverNow(),
    });
    batch.set(shopRef.collection("transactions").doc(), {
      shopId: req.shopCtx.shopId,
      ownerUid: req.shopCtx.ownerUid,
      memberUids: req.shopCtx.memberUids,
      direction: "OUT",
      category: "PARTNER_WITHDRAWAL",
      amount: amt,
      splitCash: ch === "CASH" ? amt : 0,
      splitJazzCash: ch === "JAZZCASH" ? amt : 0,
      splitEasyPaisa: ch === "EASYPAISA" ? amt : 0,
      splitBank: ch === "BANK" ? amt : 0,
      splitRaast: ch === "RAAST" ? amt : 0,
      partnerId: String(partner_id),
      note: String(note).slice(0, 300),
      dateKey: todayKey(),
      correctionEntry: false,
      recordedBy: `Muse (${req.shopCtx.partnerName})`,
      createdAt: serverNow(),
    });
    await batch.commit();
    await writeAudit(db, req.shopCtx, "API_PARTNER_DRAWING", `Partner ${partner_id} drew ${amt}`, "", String(amt));
    ok(res, "Partner withdrawal recorded", { amount: amt }, 201);
  } catch (err) {
    fail(res, "Failed to record partner drawing", 500);
  }
});

// 11. POST /api/pending-payments (Creates PENDING entry only from JazzCash SMS/alert)
app.post("/api/pending-payments", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { khata_no, customer_name = "", amount, channel = "JAZZCASH", reference_id = "" } = req.body || {};
    const amt = Math.round(Number(amount));
    if (!khata_no || !amt || amt <= 0) return fail(res, "khata_no and positive amount required");
    const db = getDb();
    const ref = await db.collection("shops").doc(req.shopCtx.shopId).collection("pendingPayments").add({
      shopId: req.shopCtx.shopId,
      ownerUid: req.shopCtx.ownerUid,
      memberUids: req.shopCtx.memberUids,
      khataNo: String(khata_no).slice(0, 40),
      customerName: String(customer_name || khata_no).slice(0, 100),
      amount: amt,
      channel: String(channel).toUpperCase(),
      referenceId: String(reference_id).slice(0, 80),
      proofLabel: "SMS Alert",
      source: "JAZZCASH_SMS",
      status: "PENDING",
      createdAt: serverNow(),
      updatedAt: serverNow(),
    });
    await writeAudit(db, req.shopCtx, "API_PENDING_PAYMENT", `Created PENDING alert ${khata_no} ${amt}`, "", reference_id);
    ok(res, "Pending payment created. Owner must confirm in app.", { pending_id: ref.id }, 201);
  } catch (err) {
    fail(res, "Failed to create pending payment", 500);
  }
});

// 12. POST /api/corrections (Non-destructive reversal + audit log)
app.post("/api/corrections", requireApiKey, requireWritePermission, async (req, res) => {
  try {
    const { reverses_tx_id, reason = "API correction" } = req.body || {};
    if (!reverses_tx_id) return fail(res, "reverses_tx_id is required");
    const db = getDb();
    const shopRef = db.collection("shops").doc(req.shopCtx.shopId);
    const origSnap = await shopRef.collection("transactions").doc(String(reverses_tx_id)).get();
    if (!origSnap.exists) return fail(res, "Original transaction not found", 404);
    const orig = origSnap.data();
    const revRef = await shopRef.collection("transactions").add({
      shopId: req.shopCtx.shopId,
      ownerUid: req.shopCtx.ownerUid,
      memberUids: req.shopCtx.memberUids,
      direction: orig.direction === "IN" ? "OUT" : "IN",
      category: `REVERSAL_${orig.category}`.slice(0, 40),
      amount: orig.amount,
      splitCash: orig.splitCash || 0,
      splitJazzCash: orig.splitJazzCash || 0,
      splitEasyPaisa: orig.splitEasyPaisa || 0,
      splitBank: orig.splitBank || 0,
      splitRaast: orig.splitRaast || 0,
      reversesTxId: String(reverses_tx_id),
      correctionEntry: true,
      note: `Correction: ${String(reason).slice(0, 220)}`,
      dateKey: todayKey(),
      recordedBy: `Muse (${req.shopCtx.partnerName})`,
      createdAt: serverNow(),
    });
    await writeAudit(db, req.shopCtx, "API_CORRECTION", `Reversed ${reverses_tx_id}: ${reason}`, String(orig.amount), revRef.id);
    ok(res, "Non-destructive reversal entry created", { reversal_tx_id: revRef.id }, 201);
  } catch (err) {
    fail(res, "Failed to create correction", 500);
  }
});

// Explicitly confirm NO DELETE endpoint exists
app.all("/api/*", (_req, res) => fail(res, "Endpoint not found. Delete operations are strictly disabled.", 404));

const PORT = Number(process.env.PORT || 3000);
app.listen(PORT, () => console.log(`✅ Bike Ledger Pro Munshi API running on port ${PORT}`));
