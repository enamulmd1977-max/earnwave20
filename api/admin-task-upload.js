
import crypto from "node:crypto";

function verifyTelegram(initData) {
  if (!initData || !process.env.BOT_TOKEN) return null;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");

  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return null;

  params.delete("hash");

  const check = [...params.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");

  const secret = crypto.createHmac("sha256", "WebAppData")
    .update(process.env.BOT_TOKEN).digest();

  const calculated = crypto.createHmac("sha256", secret)
    .update(check).digest("hex");

  const a = Buffer.from(hash, "hex");
  const b = Buffer.from(calculated, "hex");

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  const authDate = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || now - authDate > 300 || authDate > now + 30) {
    return null;
  }

  try {
    return JSON.parse(params.get("user") || "{}");
  } catch {
    return null;
  }
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const {
      initData,
      fileName,
      mimeType,
      fileBase64
    } = req.body || {};

    const user = verifyTelegram(initData);

    if (!user || String(user.id) !== String(process.env.ADMIN_TELEGRAM_ID)) {
      return res.status(403).json({ ok: false, error: "Admin access denied" });
    }

    const allowedTypes = {
      "image/jpeg": "jpg",
      "image/png": "png",
      "image/webp": "webp",
      "application/pdf": "pdf",
      "application/vnd.ms-excel": "xls",
      "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
      "text/csv": "csv"
    };

    if (!allowedTypes[mimeType] || typeof fileBase64 !== "string") {
      return res.status(400).json({ ok: false, error: "Unsupported file type" });
    }

    const base64 = fileBase64.replace(/^data:[^;]+;base64,/, "");

    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(base64)) {
      return res.status(400).json({ ok: false, error: "Invalid file data" });
    }

    const fileBuffer = Buffer.from(base64, "base64");

    if (!fileBuffer.length || fileBuffer.length > 3 * 1024 * 1024) {
      return res.status(400).json({
        ok: false,
        error: "File must be smaller than 3 MB"
      });
    }

    const supabaseUrl = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SECRET_KEY;

    if (!supabaseUrl || !key) {
      return res.status(500).json({ ok: false, error: "Missing configuration" });
    }

    const extension = allowedTypes[mimeType];
    const path = `tasks/${crypto.randomUUID()}.${extension}`;

    const uploadResponse = await fetch(
      `${supabaseUrl}/storage/v1/object/task-assets/${path}`,
      {
        method: "POST",
        headers: {
          apikey: key,
          Authorization: `Bearer ${key}`,
          "Content-Type": mimeType,
          "x-upsert": "false"
        },
        body: fileBuffer
      }
    );

    if (!uploadResponse.ok) {
      console.error("Storage upload:", await uploadResponse.text());
      return res.status(500).json({ ok: false, error: "File upload failed" });
    }

    const publicUrl =
      `${supabaseUrl}/storage/v1/object/public/task-assets/${path}`;

    return res.status(200).json({
      ok: true,
      fileUrl: publicUrl,
      fileName: String(fileName || `task.${extension}`).slice(0, 150),
      fileType: mimeType
    });

  } catch (error) {
    console.error("Task upload error:", error);
    return res.status(500).json({ ok: false, error: "Server error" });
  }
}
