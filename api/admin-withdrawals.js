
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const { initData } = req.body || {};
    const botToken = process.env.BOT_TOKEN;
    const adminId = process.env.ADMIN_TELEGRAM_ID;
    const url = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SECRET_KEY;

    if (!initData || !botToken || !adminId || !url || !key) {
      return res.status(400).json({ error: "Missing configuration" });
    }

    const params = new URLSearchParams(initData);
    const hash = params.get("hash");
    params.delete("hash");

    if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) {
      return res.status(401).json({ error: "Invalid Telegram data" });
    }

    const checkString = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`)
      .join("\n");

    const secret = crypto
      .createHmac("sha256", "WebAppData")
      .update(botToken)
      .digest();

    const calculated = crypto
      .createHmac("sha256", secret)
      .update(checkString)
      .digest("hex");

    const a = Buffer.from(hash, "hex");
    const b = Buffer.from(calculated, "hex");

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: "Verification failed" });
    }

    const authDate = Number(params.get("auth_date"));

    if (!authDate || Math.abs(Date.now() / 1000 - authDate) > 300) {
      return res.status(401).json({ error: "Session expired" });
    }

    const user = JSON.parse(params.get("user") || "{}");

    if (String(user.id) !== String(adminId)) {
      return res.status(403).json({ error: "Admin access denied" });
    }

    const response = await fetch(
      `${url}/rest/v1/withdrawals?select=id,user_id,amount,method,account_details,status,created_at&order=id.desc`,
      {
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`
        }
      }
    );

    if (!response.ok) {
      return res.status(500).json({
        error: "Could not load withdrawal requests"
      });
    }

    const withdrawals = await response.json();

    return res.status(200).json({
      ok: true,
      withdrawals
    });

  } catch (error) {
    console.error("Admin withdrawal error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
