
import crypto from "crypto";

export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).send("Method not allowed");
  }

  try {
    const {
      uid,
      pid,
      reward,
      txid,
      type,
      status,
      signature
    } = req.query;

    const SECURITY_HASH = process.env.ADSLAB_SECURITY_HASH;
    const SUPABASE_URL = process.env.SUPABASE_URL;
    const SUPABASE_KEY = process.env.SUPABASE_SECRET_KEY;

    const PLACEMENT_ID = "task-xsNqXvlNjZhl";
    const USER_RATE = 90;

    if (!SECURITY_HASH || !SUPABASE_URL || !SUPABASE_KEY) {
      return res.status(500).send("Server configuration error");
    }

    if (
      !uid || !pid || !reward || !txid ||
      !signature || pid !== PLACEMENT_ID ||
     type !== "shortlink" || (status && status !== "completed")
    ) {
      return res.status(400).send("Invalid postback");
    }

    const expected = crypto
      .createHash("sha256")
      .update(`${txid}-${SECURITY_HASH}`)
      .digest("hex");

    const received = String(signature).toLowerCase();

    if (
      !/^[a-f0-9]{64}$/.test(received) ||
      !crypto.timingSafeEqual(
        Buffer.from(expected, "hex"),
        Buffer.from(received, "hex")
      )
    ) {
      return res.status(403).send("Invalid signature");
    }

    const usd = Number(reward);
    const userId = Number(uid);

    if (
      !Number.isFinite(usd) || usd <= 0 ||
      !Number.isSafeInteger(userId) || userId <= 0
    ) {
      return res.status(400).send("Invalid reward or user");
    }

    const points = Math.round(usd * 1000);
    const taka = Number((usd * USER_RATE).toFixed(2));

    const response = await fetch(
      `${SUPABASE_URL}/rest/v1/rpc/process_adslab_shortlink`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "apikey": SUPABASE_KEY,
          "Authorization": `Bearer ${SUPABASE_KEY}`
        },
        body: JSON.stringify({
          p_txid: String(txid),
          p_user_id: userId,
          p_placement_id: String(pid),
          p_reward_usd: usd,
          p_reward_points: points,
          p_reward_bdt: taka
        })
      }
    );

    const result = await response.text();

    if (!response.ok) {
      console.error("AdsLab Supabase error:", result);
      return res.status(500).send("Reward processing failed");
    }

   console.log("AdsLab RPC result:", result);

return res.status(200).json({
  success: true,
  supabase_response: result
});

  } catch (error) {
    console.error("AdsLab postback error:", error);
    return res.status(500).send("Server error");
  }
}
