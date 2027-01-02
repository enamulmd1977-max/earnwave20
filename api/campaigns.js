
export default async function handler(req, res) {
  if (req.method !== "GET") {
    return res.status(405).json({ error: "Method not allowed" });
  }

  try {
    const supabaseUrl = process.env.SUPABASE_URL;
    const supabaseKey = process.env.SUPABASE_SECRET_KEY;

    if (!supabaseUrl || !supabaseKey) {
      return res.status(500).json({ error: "Missing configuration" });
    }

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

    const campaigns = await response.json();

    return res.status(200).json({
      ok: true,
      campaigns
    });
  } catch (error) {
    console.error("Campaign error:", error);
    return res.status(500).json({ error: "Server error" });
  }
}
