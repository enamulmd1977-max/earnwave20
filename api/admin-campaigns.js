
import crypto from "node:crypto";

function verifyTelegram(initData) {
  if (!initData || !process.env.BOT_TOKEN) return false;

  const params = new URLSearchParams(initData);
  const hash = params.get("hash");

  if (!hash || !/^[a-f0-9]{64}$/i.test(hash)) return false;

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

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return false;

  const authDate = Number(params.get("auth_date"));
  const now = Math.floor(Date.now() / 1000);

  if (!authDate || now - authDate > 300 || authDate > now + 30) {
    return false;
  }

  const user = JSON.parse(params.get("user") || "{}");
  return String(user.id) === String(process.env.ADMIN_TELEGRAM_ID);
}

export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  try {
    const {
      initData, title, description, reward,
      taskLink, fileName, mimeType, fileBase64
    } = req.body || {};

    if (!verifyTelegram(initData)) {
      return res.status(403).json({ ok: false, error: "Admin access denied" });
    }

    if (
      typeof title !== "string" || !title.trim() ||
      typeof description !== "string" ||
      !Number.isFinite(Number(reward)) ||
      Number(reward) <= 0 || Number(reward) > 100000
    ) {
      return res.status(400).json({ ok: false, error: "Invalid task details" });
    }

    let safeTaskLink = null;

    if (taskLink) {
      try {
        const parsed = new URL(taskLink);
        if (!["https:", "http:"].includes(parsed.protocol)) throw new Error();
        safeTaskLink = parsed.toString();
      } catch {
        return res.status(400).json({ ok: false, error: "Invalid task link" });
      }
    }

    const url = process.env.SUPABASE_URL;
    const key = process.env.SUPABASE_SECRET_KEY;

    if (!url || !key) {
      return res.status(500).json({ ok: false, error: "Missing configuration" });
    }

    let imageUrl = null;
    let uploadedFileUrl = null;
    let uploadedFileName = null;
    let uploadedFileType = null;

    // Optional image or document upload
    if (fileBase64) {
      const allowedTypes = {
        "image/jpeg": "jpg",
        "image/png": "png",
        "image/webp": "webp",
        "application/pdf": "pdf",
        "application/vnd.ms-excel": "xls",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": "xlsx",
        "text/csv": "csv"
      };

      const extension = allowedTypes[mimeType];

      if (!extension || typeof fileBase64 !== "string") {
        return res.status(400).json({ ok: false, error: "Unsupported file type" });
      }

      const base64 = fileBase64.replace(/^data:[^;]+;base64,/, "");

      if (!/^[A-Za-z0-9+/]*={0,2}$/.test(base64)) {
        return res.status(400).json({ ok: false, error: "Invalid file data" });
      }

      const buffer = Buffer.from(base64, "base64");

      if (!buffer.length || buffer.length > 3 * 1024 * 1024) {
        return res.status(400).json({ ok: false, error: "File must be under 3 MB" });
      }

      const path = `tasks/${crypto.randomUUID()}.${extension}`;

      const upload = await fetch(
        `${url}/storage/v1/object/task-assets/${path}`,
        {
          method: "POST",
          headers: {
            apikey: key,
            Authorization: `Bearer ${key}`,
            "Content-Type": mimeType,
            "x-upsert": "false"
          },
          body: buffer
        }
      );

      if (!upload.ok) {
        console.error("Upload error:", await upload.text());
        return res.status(500).json({ ok: false, error: "File upload failed" });
      }

      const publicUrl = `${url}/storage/v1/object/public/task-assets/${path}`;

      uploadedFileUrl = publicUrl;
      uploadedFileName = String(fileName || `task.${extension}`).slice(0, 150);
      uploadedFileType = mimeType;

      if (mimeType.startsWith("image/")) {
        imageUrl = publicUrl;
      }
    }

    const response = await fetch(`${url}/rest/v1/campaigns`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        apikey: key,
        Authorization: `Bearer ${key}`,
        Prefer: "return=representation"
      },
      body: JSON.stringify({
        title: title.trim(),
        description: description.trim(),
        reward: Number(reward),
        task_link: safeTaskLink,
        image_url: imageUrl,
        file_url: uploadedFileUrl,
        file_name: uploadedFileName,
        file_type: uploadedFileType,
        ad_type: "offer",
        active: true
      })
    });

    if (!response.ok) {
      console.error("Campaign insert:", await response.text());
      return res.status(500).json({ ok: false, error: "Task could not be saved" });
    }

    const campaigns = await response.json();

    return res.status(201).json({
      ok: true,
      campaign: campaigns[0]
    });

  } catch (error) {
    console.error("Admin campaign error:", error);
    return res.status(500).json({ ok: false, error: "Server error" });
  }
}
