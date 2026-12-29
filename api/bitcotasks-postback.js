import crypto from "node:crypto";

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).send("Method not allowed");
  }

  try {
    const secret = process.env.BITCOTASKS_SECRET;
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;

    if (!secret || !supabaseUrl || !supabaseKey) {
      console.error("BitcoTasks configuration missing");
      return res.status(500).send("ERROR");
    }

let body = req.body;

if (Buffer.isBuffer(body)) {
  body = body.toString("utf8");
}

if (!body || typeof body !== "object" || Buffer.isBuffer(body)) {
  let raw = "";

  for await (const chunk of req) {
    raw += chunk.toString("utf8");
  }

  const contentType = String(req.headers["content-type"] || "");

  if (contentType.includes("application/json")) {
    try {
      body = JSON.parse(raw);
    } catch {
      body = {};
    }
  } else {
    body = Object.fromEntries(new URLSearchParams(raw));
  }
}

if (!body || typeof body !== "object") body = {};

const p = { ...req.query, ...body };
console.error("BitcoTasks request diagnostic:", {
  contentType: req.headers["content-type"] || "missing",
  contentLength: req.headers["content-length"] || "missing",
  bodyType: typeof body,
  bodyKeys: Object.keys(body || {}),
  queryKeys: Object.keys(req.query || {}),
  bodyIsEmpty: !body || Object.keys(body).length === 0
});
    const subId = String(p.subId || "");
    const transId = String(p.transId || "");
    const reward = String(p.reward || "");
    const signature = String(p.signature || "");
    const status = String(p.status || "1");
    const debug = String(p.debug || "0");

    if (
      !/^[a-zA-Z0-9_@.-]{1,128}$/.test(subId) ||
      !/^[a-zA-Z0-9_-]{1,64}$/.test(transId) ||
      !/^\d+(?:\.\d+)?$/.test(reward) ||
      reward.length > 30 ||
      !["1", "2"].includes(status) ||
      !/^[a-fA-F0-9]{32}$/.test(signature)
    ) {
      console.error("BitcoTasks invalid fields:", {
        hasSubId: !!subId,
        hasTransId: !!transId,
        hasReward: !!reward,
        hasSignature: !!signature,
        status,
        debug
      });

      return res.status(400).send("ERROR");
    }

    if (!Number.isFinite(Number(reward)) || Number(reward) <= 0) {
      return res.status(400).send("ERROR");
    }

    const expected = crypto
      .createHash("md5")
      .update(subId + transId + reward + secret)
      .digest("hex");

    const a = Buffer.from(expected.toLowerCase());
    const b = Buffer.from(signature.toLowerCase());

    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      console.error("BitcoTasks signature mismatch");
      return res.status(403).send("ERROR");
    }

    // Never credit dashboard test postbacks
    if (debug === "1") {
      return res.status(200).type("text/plain").send("ok");
    }

    const response = await fetch(
      `${supabaseUrl}/rest/v1/rpc/process_bitcotasks_postback`,
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          apikey: supabaseKey,
          Authorization: `Bearer ${supabaseKey}`
        },
        body: JSON.stringify({
          p_trans_id: transId,
          p_user_id: subId,
          p_reward: reward,
          p_status: Number(status)
        })
      }
    );

    if (!response.ok) {
      console.error(
        "BitcoTasks database error:",
        await response.text()
      );
      return res.status(500).send("ERROR");
    }

    return res.status(200).type("text/plain").send("ok");

  } catch (error) {
    console.error("BitcoTasks postback error:", error);
    return res.status(500).send("ERROR");
  }
}
