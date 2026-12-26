
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const { initData, title, description, reward } = req.body || {};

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

    if (!hash) {
      return res.status(401).json({ error: "Invalid Telegram data" });
    }

    const check = [...params.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([k, v]) => `${k}=${v}`).join("\n");

    const secret = crypto.createHmac("sha256", "WebAppData")
      .update(botToken).digest();

    const calculated = crypto.createHmac("sha256", secret)
      .update(check).digest("hex");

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

    if (
      typeof title !== "string" || !title.trim() ||
      typeof description !== "string" ||
      !Number.isFinite(Number(reward)) ||
      Number(reward) <= 0 || Number(reward) > 100000
    ) {
      return res.status(400).json({ error: "Invalid task details" });
    }

    const response = await fetch(`${url}/rest/v1/campaigns`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: key,
        Authorization: `Bearer ${key}`,
        Prefer: "return=representation"
      },
      body: JSON.stringify({
        title: title.trim(),
        description: description.trim(),
        reward: Number(reward),
        ad_type: "offer",
        active: true
      })
    });

    if (!response.ok) {
      console.error("Campaign insert:", await response.text());
      return res.status(500).json({ error: "Task could not be saved" });
    }

    const campaigns = await response.json();

    return res.status(201).json({
      ok: true,
      campaign: campaigns[0]
    });

  } catch (error) {
    console.error("Admin campaign error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
