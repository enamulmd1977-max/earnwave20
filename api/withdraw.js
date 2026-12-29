
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const {
      initData,
      amount,
      method,
      accountDetails
    } = req.body || {};

    const botToken = process.env.BOT_TOKEN;
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;
    const adminId = process.env.ADMIN_TELEGRAM_ID;

    if (!initData || !botToken || !supabaseUrl || !supabaseKey || !adminId) {
      return res.status(400).json({ error: "Missing configuration" });
    }

    // Verify Telegram initData
    const params = new URLSearchParams(initData);
    const hash = params.get("hash");
    params.delete("hash");

    if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) {
      return res.status(401).json({ error: "Invalid Telegram data" });
    }

    const dataCheckString = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const secret = crypto
      .createHmac("sha256", "WebAppData")
      .update(botToken)
      .digest();

    const calculatedHash = crypto
      .createHmac("sha256", secret)
      .update(dataCheckString)
      .digest("hex");

    const a = Buffer.from(hash, "hex");
    const b = Buffer.from(calculatedHash, "hex");

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: "Telegram verification failed" });
    }

    const authDate = Number(params.get("auth_date"));
    const now = Date.now() / 1000;

    if (!authDate || now - authDate > 300 || authDate > now + 30) {
      return res.status(401).json({ error: "Telegram session expired" });
    }

    const user = JSON.parse(params.get("user") || "{}");

    if (!Number.isSafeInteger(user.id) || user.id <= 0) {
      return res.status(401).json({ error: "Invalid Telegram user" });
    }

    // Validate withdrawal details
    const value = Number(amount);
    const paymentMethod = String(method || "").toLowerCase();
    const account = String(accountDetails || "").trim();

    if (!Number.isFinite(value) || !/^\d+(\.\d{1,2})?$/.test(String(amount))) {
      return res.status(400).json({ error: "Invalid amount" });
    }

    if (value < 50 || value > 500) {
      return res.status(400).json({ error: "Amount must be ৳50–৳500" });
    }

    if (!["bkash", "nagad", "binance"].includes(paymentMethod)) {
      return res.status(400).json({ error: "Invalid payment method" });
    }

    if (
      ["bkash", "nagad"].includes(paymentMethod) &&
      !/^01[3-9]\d{8}$/.test(account)
    ) {
      return res.status(400).json({ error: "Enter a valid 11-digit mobile number" });
    }

    if (
  paymentMethod === "binance" &&
  !/^0x[a-fA-F0-9]{40}$/.test(account)
) {
  return res.status(400).json({
    error: "Enter a valid USDT BEP20 wallet address"
  });
}
    // Create withdrawal using the database transaction
    const rpcResponse = await fetch(
      `${supabaseUrl}/rest/v1/rpc/create_withdrawal`,
      {
        method: "POST",
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          p_user_id: user.id,
          p_amount: value,
          p_method: paymentMethod,
          p_account_details: account
        })
      }
    );

    const result = await rpcResponse.json();

    if (!rpcResponse.ok) {
      return res.status(400).json({
        error: result.message || result.details || "Withdrawal request failed"
      });
    }

    // Notify admin
    const message =
      `New Withdrawal Request\n\n` +
      `User ID: ${user.id}\n` +
      `Name: ${user.first_name || "User"}\n` +
      `Amount: ৳${value.toFixed(2)}\n` +
      `Method: ${paymentMethod}\n` +
      `Account: ${account}\n` +
      `Request ID: ${result.withdrawal_id}`;

    let adminNotified = false;

    try {
      const telegramResponse = await fetch(
        `https://api.telegram.org/bot${botToken}/sendMessage`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            chat_id: adminId,
            text: message
          })
        }
      );

      adminNotified = telegramResponse.ok;
    } catch (error) {
      console.error("Admin notification error:", error);
    }

    return res.status(200).json({
      ok: true,
      withdrawal: result,
      adminNotified
    });

  } catch (error) {
    console.error("Withdrawal API error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
