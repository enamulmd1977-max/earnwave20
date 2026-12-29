
import crypto from "node:crypto";
import net from "node:net";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const initData = req.body?.initData;
    const botToken = process.env.BOT_TOKEN;
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;
    const antiProxyKey = process.env.ADSLAB_ANTIPROXY_KEY;

    if (!initData || !botToken || !supabaseUrl || !supabaseKey || !antiProxyKey) {
      return res.status(500).json({ error: "Missing configuration" });
    }

    // Verify Telegram initData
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
    const now = Date.now() / 1000;

    if (!authDate || now - authDate > 300 || authDate > now + 30) {
      return res.status(401).json({ error: "Session expired" });
    }

    const user = JSON.parse(params.get("user") || "{}");

    if (!Number.isSafeInteger(user.id) || user.id <= 0) {
      return res.status(400).json({ error: "Invalid user" });
    }

    // Get client IP from Vercel request headers
    const forwardedFor = req.headers["x-forwarded-for"];
    const clientIp = (
      typeof forwardedFor === "string"
        ? forwardedFor.split(",")[0].trim()
        : req.headers["x-real-ip"]
    );

    if (!clientIp || net.isIP(clientIp) === 0) {
      return res.status(403).json({ error: "Could not verify client IP" });
    }

    // Check IP with AdsLab Anti-Proxy API
    const checkUrl = new URL(
      "https://adslab.me/api/v1/anti-proxy/check"
    );
    checkUrl.searchParams.set("key", antiProxyKey);
    checkUrl.searchParams.set("ip", clientIp);

    const ipResponse = await fetch(checkUrl, {
      method: "GET",
      signal: AbortSignal.timeout(8000)
    });

    if (!ipResponse.ok) {
      console.error("AdsLab API HTTP error:", ipResponse.status);
      return res.status(503).json({ error: "Security check unavailable" });
    }

    const ipData = await ipResponse.json();

    if (ipData.status !== "success") {
      return res.status(503).json({ error: "IP verification failed" });
    }

    if (ipData.proxy === true || ipData.hosting === true) {
      return res.status(403).json({
        error: "VPN or proxy connection detected"
      });
    }

    // Create Monetag ad event
    const ymid = crypto.randomUUID();
    const zoneId = "12551026";

    const response = await fetch(
      `${supabaseUrl}/rest/v1/rpc/create_monetag_event`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        },
        body: JSON.stringify({
          p_ymid: ymid,
          p_user_id: user.id,
          p_zone_id: zoneId,
          p_request_var: "watch_ads"
        })
      }
    );

    if (!response.ok) {
      console.error("Ad event creation failed:", await response.text());
      return res.status(500).json({ error: "Could not start ad" });
    }

    const created = await response.json();

    if (created !== true) {
      return res.status(500).json({ error: "Could not register ad event" });
    }

    return res.status(200).json({ ok: true, ymid });

  } catch (error) {
    console.error("Ad start error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}

