
import crypto from "node:crypto";

function verifyTelegram(initData) {
  if (!initData || !process.env.BOT_TOKEN) return false;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return false;

  params.delete("hash");

  const checkString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secret = crypto.createHmac("sha256", "WebAppData")
    .update(process.env.BOT_TOKEN).digest();

  const calculated = crypto.createHmac("sha256", secret)
    .update(checkString).digest("hex");

  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(calculated, "hex");

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return false;
  }

  const authDate = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  return !!authDate && now - authDate <= 300 && authDate <= now + 30;
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false });
  }

  try {
    if (!verifyTelegram(req.body?.initData)) {
      return res.status(401).json({
        ok: false,
        error: "Invalid Telegram session"
      });
    }

    const response = await fetch(
      `${process.env.SUPABASE_URL}/rest/v1/app_settings?id=eq.1&select=min_withdraw,max_withdraw`,
      {
        headers: {
          apikey: process.env.SUPABASE_SECRET_KEY,
          Authorization: `Bearer ${process.env.SUPABASE_SECRET_KEY}`
        }
      }
    );

    const data = await response.json();

    if (!response.ok || !data.length) {
      return res.status(500).json({
        ok: false,
        error: "Settings not found"
      });
    }

    return res.status(200).json({
      ok: true,
      settings: data[0]
    });

  } catch (error) {
    console.error(error);
    return res.status(500).json({
      ok: false,
      error: "Server error"
    });
  }
}
