import { createHash, timingSafeEqual } from "node:crypto";

// Only verification hashes belong in this file. Never enter a bot token here.
const digest = (s) => createHash("sha256").update(s).digest("hex");
const DEVICE = "749aa9782d1f86affc62a5805f8cf95b28470afc502b1f7f7b3e4be8bbe2e059";
const DESTINATION = "8bef5772a61a30bafefeb8645fcc9cdea673015bf09163d1acbf8648d25d2cf5";

export default async function handler(req, res) {
  res.setHeader("Cache-Control", "no-store");
  const reply = (status, text) => res.status(status).send(text);
  if (req.headers.host !== "mc-relay-lpf4.vercel.app") return reply(404, "Unavailable");
  let channel;
  try {
    channel = JSON.parse(process.env.CHANNEL_MAP_JSON).d;
  } catch {
    return reply(503, "Not configured");
  }
  if (!process.env.DISCORD_BOT_TOKEN || typeof channel !== "string" ||
      !/^[0-9]{17,20}$/.test(channel) || digest(channel) !== DESTINATION) {
    return reply(503, "Not configured");
  }
  const label = (process.env.FTAM_D_LABEL || "").trim();
  const hasLabel = /^[A-Za-z0-9][A-Za-z0-9 -]{0,39}$/.test(label);
  if (req.method === "GET") {
    res.setHeader("X-FTAM-Label", hasLabel ? "configured" : "default");
    return reply(200, "ftam-d-v1");
  }
  if (req.method !== "POST") return reply(405, "POST only");
  const key = req.headers["x-auth"];
  if (typeof key !== "string" || !/^[0-9a-f]{64}$/.test(key) ||
      !timingSafeEqual(Buffer.from(digest(key)), Buffer.from(DEVICE))) {
    return reply(403, "Denied");
  }
  // No message text, destination, player identity or coordinates from the game.
  const body = req.body;
  if (!body || Object.keys(body).length !== 1 || !Number.isSafeInteger(body.boot) ||
      body.boot < 1 || body.boot > 2147483647) return reply(400, "Invalid boot");
  const content = body.boot <= 2
    ? "[SETUP " + body.boot + "/2] ComputerCraft d - " +
      (body.boot === 1 ? "in-game startup verified." : "automatic restart verified.")
    : "[BOOT] " + (hasLabel ? label : "ComputerCraft d") + " - possible chunk load or computer reboot.";
  const nonce = digest("ftam-d/" + DEVICE + "/" + body.boot).slice(0, 24);
  try {
    const r = await fetch("https://discord.com/api/v10/channels/" + channel + "/messages", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(8000),
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bot " + process.env.DISCORD_BOT_TOKEN
      },
      body: JSON.stringify({ content, nonce, enforce_nonce: true, allowed_mentions: { parse: [] } })
    });
    if (!r.ok) return reply(r.status === 429 ? 429 : 502, "Delivery failed");
    const posted = await r.json();
    if (posted.channel_id !== channel || posted.content !== content ||
        posted.author?.bot !== true || !posted.id) return reply(502, "No receipt");
    return reply(200, "d-ok-" + body.boot);
  } catch {
    return reply(502, "Delivery unavailable");
  }
}
