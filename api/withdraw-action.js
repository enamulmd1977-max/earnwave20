
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const { initData, withdrawalId, action } = req.body || {};

    const botToken = process.env.BOT_TOKEN;
    const adminId = process.env.ADMIN_TELEGRAM_ID;
    const url = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SECRET_KEY;

    if (!initData || !withdrawalId || !action || !botToken || !adminId || !url || !key) {
      return res.status(400).json({ ok: false, error: "Missing information" });
    }

    if (!["approve", "reject"].includes(action)) {
      return res.status(400).json({ ok: false, error: "Invalid action" });
    }

    if (!/^\d+$/.test(String(withdrawalId))) {
      return res.status(400).json({ ok: false, error: "Invalid request ID" });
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

    if (String(user.id) !== String(adminId)) {
      return res.status(403).json({ ok: false, error: "Admin access denied" });
    }

    const response = await fetch(
      `${url}/rest/v1/rpc/admin_process_withdrawal`,
      {
        method: "POST",
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`,
          "Content-Type": "application/json"
        },
        body: JSON.stringify({
          p_withdrawal_id: Number(withdrawalId),
          p_action: action
        })
      }
    );

    const result = await response.json();

    if (!response.ok) {
      return res.status(400).json({
        ok: false,
        error: result.message || result.details || "Could not process withdrawal"
      });
    }

    return res.status(200).json({
      ok: true,
      result
    });

  } catch (error) {
    console.error("Withdrawal action error:", error);
    return res.status(500).json({ ok: false, error: "Server error" });
  }
}
