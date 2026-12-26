
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const { initData } = req.body || {};
    const botToken = process.env.BOT_TOKEN;
    const adminId = process.env.ADMIN_TELEGRAM_ID;
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;

    if (!initData || !botToken || !adminId ||
        !supabaseUrl || !supabaseKey) {
      return res.status(400).json({ error: "Missing configuration" });
    }

    const params = new URLSearchParams(initData);
    const hash = params.get("hash");
    params.delete("hash");

    if (!hash) {
      return res.status(401).json({ error: "Invalid Telegram data" });
    }

    const checkString = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([key, value]) => `${key}=${value}`)
      .join("\n");

    const secret = crypto
      .createHmac("sha256", "WebAppData")
      .update(botToken)
      .digest();

    const calculatedHash = crypto
      .createHmac("sha256", secret)
      .update(checkString)
      .digest("hex");

    const a = Buffer.from(hash, "hex");
    const b = Buffer.from(calculatedHash, "hex");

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
      `${supabaseUrl}/rest/v1/users?select=id,balance`,
      {
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        }
      }
    );

    if (!response.ok) {
      throw new Error("Database request failed");
    }

    const users = await response.json();

    const totalBalance = users.reduce(
      (sum, item) => sum + Number(item.balance || 0),
      0
    );

    return res.status(200).json({
      ok: true,
      totalMembers: users.length,
      totalBalance
    });

  } catch (error) {
    console.error("Admin stats error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}

