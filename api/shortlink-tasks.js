
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const initData = req.body?.initData;
    const botToken = process.env.BOT_TOKEN;
    const apiKey = process.env.ADSLAB_TASK_API_KEY;

    if (!initData || !botToken || !apiKey) {
      return res.status(400).json({ error: "Missing configuration" });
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
      return res.status(401).json({ error: "Telegram session expired" });
    }

    const user = JSON.parse(params.get("user") || "{}");

    if (!Number.isSafeInteger(user.id) || user.id <= 0) {
      return res.status(400).json({ error: "Invalid Telegram user" });
    }

    // Get user's IP and country
    const forwarded = req.headers["x-forwarded-for"];
    const ip =
      req.headers["cf-connecting-ip"] ||
      (typeof forwarded === "string" ? forwarded.split(",")[0].trim() : "") ||
      req.socket?.remoteAddress ||
      "127.0.0.1";

    const country = req.headers["cf-ipcountry"] || "BD";
    const userAgent = req.headers["user-agent"] || "EarnWave";

    // Fetch AdsLab shortlink tasks
    const placement = "task-xsNqXvlNjZhl";
    const type = "shortlinks";

    const url =
      `https://adslab.me/api/tasks-share/` +
      `${encodeURIComponent(placement)}/` +
      `${encodeURIComponent(apiKey)}/` +
      `${encodeURIComponent(country)}/` +
      `${encodeURIComponent(String(user.id))}/` +
      `${encodeURIComponent(ip)}/` +
      `${type}`;

    const response = await fetch(url, {
      method: "GET",
      headers: {
        "User-Agent": userAgent
      },
      signal: AbortSignal.timeout(15000)
    });

    if (!response.ok) {
      console.error("AdsLab API error:", response.status);
      return res.status(502).json({ error: "AdsLab task service unavailable" });
    }

    const result = await response.json();

    if (!result.success || !Array.isArray(result.tasks)) {
      return res.status(502).json({ error: "Could not load AdsLab tasks" });
    }

    return res.status(200).json({
      ok: true,
      count: result.tasks.length,
      tasks: result.tasks
    });

  } catch (error) {
    console.error("Shortlink task error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
