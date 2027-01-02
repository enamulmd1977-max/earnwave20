
import crypto from "node:crypto";

async function verifyTelegram(initData, botToken) {
  const params = new URLSearchParams(initData);
  const hash = params.get("hash");
  params.delete("hash");

  if (!hash) return null;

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
    return null;
  }

  const authDate = Number(params.get("auth_date"));
  const now = Date.now() / 1000;

  if (!authDate || now - authDate > 300 || authDate > now + 30) {
    return null;
  }

  try {
    const user = JSON.parse(params.get("user") || "{}");
    if (!Number.isSafeInteger(user.id) || user.id <= 0) return null;
    return user;
  } catch {
    return null;
  }
}

export default async function handler(req, res) {
  const supabaseUrl = process.env.SUPABASE_URL;
  const supabaseKey = process.env.SUPABASE_SECRET_KEY;

  if (!supabaseUrl || !supabaseKey) {
    return res.status(500).json({ error: "Missing configuration" });
  }

  // Existing task list system
  if (req.method === "GET") {
    try {
      const response = await fetch(
        `${supabaseUrl}/rest/v1/campaigns?active=eq.true&select=id,title,ad_type,description,reward,task_link,image_url,file_url,file_name,file_type&order=id.desc`,
        {
          headers: {
            apikey: supabaseKey,
            Authorization: `Bearer ${supabaseKey}`
          }
        }
      );

      if (!response.ok) {
        console.error("Campaign API error:", await response.text());
        return res.status(500).json({ error: "Could not load campaigns" });
      }

      return res.status(200).json({
        ok: true,
        campaigns: await response.json()
      });
    } catch (error) {
      console.error("Campaign error:", error);
      return res.status(500).json({ error: "Server error" });
    }
  }

  // Submit task proof
  if (req.method === "POST") {
    let uploadedPath = null;

    try {
      const {
        initData,
        campaignId,
        proofText,
        fileName,
        mimeType,
        fileBase64
      } = req.body || {};

      const botToken = process.env.BOT_TOKEN;

      if (!initData || !botToken || !campaignId) {
        return res.status(400).json({ error: "Required information missing" });
      }

      const user = await verifyTelegram(initData, botToken);

      if (!user) {
        return res.status(401).json({ error: "Telegram verification failed or session expired" });
      }

      const cleanProofText = String(proofText || "").trim();

      if (!cleanProofText && !fileBase64) {
        return res.status(400).json({ error: "Screenshot অথবা Proof Description দিন" });
      }

      const id = Number(campaignId);

      if (!Number.isSafeInteger(id) || id <= 0) {
        return res.status(400).json({ error: "Invalid task ID" });
      }

      let proofPath = null;

      if (fileBase64) {
        const allowedTypes = [
          "image/jpeg",
          "image/png",
          "image/webp"
        ];

        if (!allowedTypes.includes(mimeType)) {
          return res.status(400).json({ error: "Only JPG, PNG and WEBP images are allowed" });
        }

        const match = String(fileBase64).match(/^data:(image\/[a-zA-Z0-9.+-]+);base64,(.+)$/);

        if (!match || match[1] !== mimeType) {
          return res.status(400).json({ error: "Invalid image data" });
        }

        const buffer = Buffer.from(match[2], "base64");

        if (!buffer.length || buffer.length > 3 * 1024 * 1024) {
          return res.status(400).json({ error: "Screenshot must be under 3 MB" });
        }

        const extension = {
          "image/jpeg": "jpg",
          "image/png": "png",
          "image/webp": "webp"
        }[mimeType];

        const safeName = `${user.id}/${crypto.randomUUID()}.${extension}`;

        const uploadResponse = await fetch(
          `${supabaseUrl}/storage/v1/object/task-proofs/${safeName}`,
          {
            method: "POST",
            headers: {
              apikey: supabaseKey,
              Authorization: `Bearer ${supabaseKey}`,
              "Content-Type": mimeType,
              "x-upsert": "false"
            },
            body: buffer
          }
        );

        if (!uploadResponse.ok) {
          console.error("Proof upload error:", await uploadResponse.text());
          return res.status(500).json({ error: "Screenshot upload failed" });
        }

        uploadedPath = safeName;
        proofPath = safeName;
      }

      const rpcResponse = await fetch(
        `${supabaseUrl}/rest/v1/rpc/submit_task`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            apikey: supabaseKey,
            Authorization: `Bearer ${supabaseKey}`
          },
          body: JSON.stringify({
            p_campaign_id: id,
            p_user_id: user.id,
            p_proof_url: proofPath,
            p_proof_text: cleanProofText || null
          })
        }
      );

      const rpcResult = await rpcResponse.json();

      if (!rpcResponse.ok) {
        if (uploadedPath) {
          await fetch(
            `${supabaseUrl}/storage/v1/object/task-proofs/${uploadedPath}`,
            {
              method: "DELETE",
              headers: {
                apikey: supabaseKey,
                Authorization: `Bearer ${supabaseKey}`
              }
            }
          );
        }

        console.error("Task submission error:", rpcResult);

        return res.status(400).json({
          error: rpcResult.message || rpcResult.details || "Task submission failed. You may have already submitted this task."
        });
      }

      return res.status(200).json({
        ok: true,
        message: "Proof submitted successfully. Reward is pending admin approval.",
        submission: rpcResult
      });

    } catch (error) {
      console.error("Task submission error:", error);
      return res.status(500).json({ error: "Server error" });
    }
  }

  return res.status(405).json({ error: "Method not allowed" });
}
