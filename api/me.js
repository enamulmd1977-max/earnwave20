import crypto from "node:crypto";

export default function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  const initData = req.body?.initData;
  const botToken = process.env.BOT_TOKEN;

  if (!initData || !botToken) {
    return res.status(400).json({ error: "Missing Telegram data" });
  }

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  params.delete("hash");

  if (!hash) {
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
  if (!authDate || Date.now() / 1000 - authDate > 300) {
    return res.status(401).json({ error: "Telegram session expired" });
  }

  const user = JSON.parse(params.get("user") || "{}");

  return res.status(200).json({
    ok: true,
    user: {
      id: user.id,
      first_name: user.first_name || "",
      username: user.username || ""
    },
    message: "Telegram user verified"
  });
}
