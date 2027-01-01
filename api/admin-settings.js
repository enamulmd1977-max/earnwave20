
import crypto from "node:crypto";

function verifyAdmin(initData) {
  if (!initData || !process.env.BOT_TOKEN) return false;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return false;

  params.delete("hash");

  const checkString = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secret = crypto
    .createHmac("sha256", "WebAppData")
    .update(process.env.BOT_TOKEN)
    .digest();

  const calculated = crypto
    .createHmac("sha256", secret)
    .update(checkString)
    .digest("hex");

  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(calculated, "hex");

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return false;
  }

  const authDate = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || now - authDate > 300 || authDate > now + 30) {
    return false;
  }

  try {
    const user = JSON.parse(params.get("user") || "{}");
    return String(user.id) === String(process.env.ADMIN_TELEGRAM_ID);
  } catch {
    return false;
  }
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const { initData, action, minWithdraw, maxWithdraw } = req.body || {};

    if (!verifyAdmin(initData)) {
      return res.status(403).json({ ok: false, error: "Admin access denied" });
    }

    const url = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SECRET_KEY;

    if (!url || !key) {
      return res.status(500).json({ ok: false, error: "Missing configuration" });
    }

    const headers = {
      apikey: key,
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json"
    };

    if (action === "load") {
      const response = await fetch(
        `${url}/rest/v1/app_settings?id=eq.1&select=min_withdraw,max_withdraw`,
        { headers }
      );

      const data = await response.json();

      if (!response.ok || !data.length) {
        return res.status(500).json({ ok: false, error: "Settings load failed" });
      }

      return res.status(200).json({ ok: true, settings: data[0] });
    }

    if (action === "save") {
      const min = Number(minWithdraw);
      const max = Number(maxWithdraw);

      if (
        !Number.isFinite(min) ||
        !Number.isFinite(max) ||
        min <= 0 ||
        max < min
      ) {
        return res.status(400).json({
          ok: false,
          error: "সঠিক Minimum ও Maximum Amount দিন"
        });
      }

      const response = await fetch(
        `${url}/rest/v1/app_settings?on_conflict=id`,
        {
          method: "POST",
          headers: {
            ...headers,
            Prefer: "resolution=merge-duplicates,return=representation"
          },
          body: JSON.stringify({
            id: 1,
            min_withdraw: min,
            max_withdraw: max,
            updated_at: new Date().toISOString()
          })
        }
      );

      const data = await response.json();

      if (!response.ok) {
        console.error("Settings save failed:", data);
        return res.status(500).json({ ok: false, error: "Settings save failed" });
      }

      return res.status(200).json({ ok: true, settings: data[0] });
    }

    return res.status(400).json({ ok: false, error: "Invalid action" });

  } catch (error) {
    console.error("Admin settings error:", error);
    return res.status(500).json({ ok: false, error: "Server error" });
  }
}
