
import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const secret = process.env.MONETAG_POSTBACK_SECRET;
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;

    if (!secret || !supabaseUrl || !supabaseKey) {
      return res.status(500).json({ error: "Server configuration missing" });
    }

    const suppliedSecret = String(req.query.secret || "");

    const a = Buffer.from(secret);
    const b = Buffer.from(suppliedSecret);

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return res.status(401).json({ error: "Unauthorized" });
    }

    const {
      ymid,
      event_type,
      reward_event_type,
      zone_id
    } = req.query;

    if (!ymid || !zone_id) {
      return res.status(400).json({ error: "Missing event data" });
    }

    if (event_type !== "impression" || reward_event_type !== "valued") {
      return res.status(200).json({ ok: true, rewarded: false });
    }

    if (zone_id !== "12551026") {
      return res.status(400).json({ error: "Invalid zone" });
    }

    const eventResponse = await fetch(
      `${supabaseUrl}/rest/v1/monetag_events?ymid=eq.${encodeURIComponent(ymid)}&select=ymid,zone_id,status`,
      {
        headers: {
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        }
      }
    );

    if (!eventResponse.ok) {
      return res.status(500).json({ error: "Event lookup failed" });
    }

    const events = await eventResponse.json();
    const event = events[0];

    if (!event || event.zone_id !== zone_id) {
      return res.status(404).json({ error: "Event not found" });
    }

    if (event.status === "credited") {
      return res.status(200).json({ ok: true, rewarded: false, duplicate: true });
    }

    const rewardResponse = await fetch(
      `${supabaseUrl}/rest/v1/rpc/credit_monetag_reward`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        },
        body: JSON.stringify({ p_ymid: ymid })
      }
    );

    if (!rewardResponse.ok) {
      console.error("Reward error:", await rewardResponse.text());
      return res.status(500).json({ error: "Reward processing failed" });
    }

    const rewarded = await rewardResponse.json();

    return res.status(200).json({
      ok: true,
      rewarded: rewarded === true
    });

  } catch (error) {
    console.error("Postback error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
