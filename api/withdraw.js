
import crypto from "node:crypto";

function verifyTelegram(initData) {
  if (!initData || !process.env.BOT_TOKEN) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return null;

  params.delete("hash");

  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => `${key}=${value}`)
    .join("\n");

  const secret = crypto
    .createHmac("sha256", "WebAppData")
    .update(process.env.BOT_TOKEN)
    .digest();

  const calculatedHash = crypto
    .createHmac("sha256", secret)
    .update(dataCheckString)
    .digest("hex");

  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(calculatedHash, "hex");

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  const authDate = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || now - authDate > 300 || authDate > now + 30) {
    return null;
  }

  try {
    return JSON.parse(params.get("user") || "{}");
  } catch {
    return null;
  }
}

async function supabaseRequest(path, options = {}) {
  const response = await fetch(
    `${process.env.SUPABASE_URL}/rest/v1/${path}`,
    {
      ...options,
      headers: {
        apikey: process.env.SUPABASE_SECRET_KEY,
        Authorization: `Bearer ${process.env.SUPABASE_SECRET_KEY}`,
        "Content-Type": "application/json",
        ...options.headers
      }
    }
  );

  const text = await response.text();
  let data;

  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }

  if (!response.ok) {
    throw new Error(typeof data === "string" ? data : JSON.stringify(data));
  }

  return data;
}

async function createWithdrawal(req, res, user) {

const { amount, method, accountDetails } = req.body || {};
const value = Number(amount);
const details = String(accountDetails || "").trim();

// Load current withdrawal limits from Supabase
const settings = await supabaseRequest(
  "app_settings?id=eq.1&select=min_withdraw,max_withdraw"
);

if (!settings || !settings.length) {
  return res.status(500).json({
    ok: false,
    error: "Withdrawal settings not found"
  });
}

const minWithdraw = Number(settings[0].min_withdraw);
const maxWithdraw = Number(settings[0].max_withdraw);

if (
  !Number.isFinite(value) ||
  value < minWithdraw ||
  value > maxWithdraw ||
  !/^\d+(\.\d{1,2})?$/.test(String(amount))
) {
  return res.status(400).json({
    ok: false,
    error: `Withdrawal amount must be between ${minWithdraw} and ${maxWithdraw}`
  });
}


  if (!["bkash", "nagad", "binance"].includes(method)) {
    return res.status(400).json({ ok: false, error: "Invalid payment method" });
  }

  if (
    (["bkash", "nagad"].includes(method) && !/^01[3-9]\d{8}$/.test(details)) ||
    (method === "binance" && !/^0x[a-fA-F0-9]{40}$/.test(details))
  ) {
    return res.status(400).json({ ok: false, error: "Invalid account details" });
  }

  const result = await supabaseRequest("rpc/create_withdrawal", {
    method: "POST",
    body: JSON.stringify({
      p_user_id: user.id,
      p_amount: value,
      p_method: method,
      p_account_details: details
    })
  });

  let adminNotified = false;

  if (process.env.ADMIN_TELEGRAM_ID) {
    try {
      const notification =
        `New Withdrawal Request\n` +
        `User: ${user.id}\n` +
        `Amount: ৳${value.toFixed(2)}\n` +
        `Method: ${method}\n` +
        `Account: ${details}`;

      const telegramResponse = await fetch(
        `https://api.telegram.org/bot${process.env.BOT_TOKEN}/sendMessage`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: process.env.ADMIN_TELEGRAM_ID,
            text: notification
          })
        }
      );

      adminNotified = telegramResponse.ok;
    } catch (error) {
      console.error("Admin notification failed:", error);
    }
  }

  return res.status(200).json({
    ok: true,
    withdrawal: result,
    adminNotified
  });
}

async function withdrawalHistory(res, user) {
  const withdrawals = await supabaseRequest(
    `withdrawals?user_id=eq.${encodeURIComponent(user.id)}&select=id,amount,method,status,created_at&order=id.desc`
  );

  return res.status(200).json({ ok: true, withdrawals });
}

async function processWithdrawalAction(req, res, user) {
  if (String(user.id) !== String(process.env.ADMIN_TELEGRAM_ID)) {
    return res.status(403).json({ ok: false, error: "Admin access required" });
  }

  const { withdrawalId, action } = req.body || {};

  if (
    !/^\d+$/.test(String(withdrawalId)) ||
    !["approve", "reject"].includes(action)
  ) {
    return res.status(400).json({ ok: false, error: "Invalid request" });
  }

  const result = await supabaseRequest("rpc/admin_process_withdrawal", {
    method: "POST",
    body: JSON.stringify({
      p_withdrawal_id: Number(withdrawalId),
      p_action: action
    })
  });

  return res.status(200).json({ ok: true, result });
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const { initData } = req.body || {};
    const user = verifyTelegram(initData);

    if (!user || !user.id) {
      return res.status(401).json({
        ok: false,
        error: "Invalid or expired Telegram session"
      });
    }

    const action = String(req.query.action || "create");

    if (action === "history") {
      return await withdrawalHistory(res, user);
    }

    if (action === "action") {
      return await processWithdrawalAction(req, res, user);
    }

    if (action === "create") {
      return await createWithdrawal(req, res, user);
    }

    return res.status(400).json({ ok: false, error: "Unknown action" });

  } catch (error) {
    console.error("Withdrawal API error:", error);
    return res.status(500).json({
      ok: false,
      error: "Server error"
    });
  }
}
