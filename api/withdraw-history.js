
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const { initData } = req.body || {};
    const botToken = process.env.BOT_TOKEN;
    const url = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SECRET_KEY;

    if (!initData || !botToken || !url || !key) {
      return res.status(400).json({ ok: false, error: "Missing configuration" });
    }

    const params = new URLSearchParams(initData);
    const hash = params.get("hash");
    params.delete("hash");

    if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) {
      return res.status(401).json({ ok: false, error: "Invalid Telegram data" });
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
      return res.status(401).json({ ok: false, error: "Verification failed" });
    }

    const authDate = Number(params.get("auth_date"));

    if (!authDate || Math.abs(Date.now() / 1000 - authDate) > 300) {
      return res.status(401).json({ ok: false, error: "Session expired" });
    }

    const user = JSON.parse(params.get("user") || "{}");

    if (!Number.isSafeInteger(user.id)) {
      return res.status(401).json({ ok: false, error: "Invalid user" });
    }

    const response = await fetch(
      `${url}/rest/v1/withdrawals?user_id=eq.${user.id}&select=id,amount,method,status,created_at&order=id.desc`,
      {
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`
        }
      }
    );

    if (!response.ok) {
      return res.status(500).json({ ok: false, error: "Could not load history" });
    }

    const withdrawals = await response.json();

    return res.status(200).json({ ok: true, withdrawals });

  } catch (error) {
    console.error("Withdrawal history error:", error);
    return res.status(500).json({ ok: false, error: "Server error" });
  }
}
