
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const initData = req.body?.initData;
    const botToken = process.env.BOT_TOKEN;
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;

    if (!initData || !botToken || !supabaseUrl || !supabaseKey) {
      return res.status(400).json({ error: "Missing required configuration" });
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

    if (
      !authDate ||
      Date.now() / 1000 - authDate > 300 ||
      authDate > Date.now() / 1000 + 30
    ) {
      return res.status(401).json({ error: "Telegram session expired" });
    }

    const user = JSON.parse(params.get("user") || "{}");

    if (!user.id || !Number.isSafeInteger(user.id)) {
      return res.status(400).json({ error: "Invalid Telegram user" });
    }

    const dbResponse = await fetch(
      `${supabaseUrl}/rest/v1/users?on_conflict=id`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`,
          Prefer: "resolution=ignore-duplicates,return=minimal"
        },
        body: JSON.stringify({
          id: user.id,
          first_name: user.first_name || "",
          username: user.username || "",
          balance: 0,
          total_earned: 0
        })
      }
    );

    if (!dbResponse.ok) {
      const errorText = await dbResponse.text();
      console.error("Supabase registration error:", errorText);
      return res.status(500).json({ error: "User registration failed" });
    }

    const userResponse = await fetch(
      `${supabaseUrl}/rest/v1/users?id=eq.${user.id}&select=id,first_name,username,balance,pending_balance,total_earned`,
      {
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        }
      }
    );

    if (!userResponse.ok) {
      return res.status(500).json({ error: "Could not load user balance" });
    }

    const users = await userResponse.json();
    const savedUser = users[0];

    if (!savedUser) {
      return res.status(404).json({ error: "User not found" });
    }

    return res.status(200).json({
      ok: true,
      user: savedUser,
      message: "Telegram user verified and registered"
    });

  } catch (error) {
    console.error("User API error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
