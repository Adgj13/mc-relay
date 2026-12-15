import { createHash, createPublicKey, timingSafeEqual, verify } from "node:crypto";

// Only verification hashes belong in this file. Never enter a bot token here.
const digest = (s) => createHash("sha256").update(s).digest("hex");
const DEVICE = "749aa9782d1f86affc62a5805f8cf95b28470afc502b1f7f7b3e4be8bbe2e059";
const DESTINATION = "8bef5772a61a30bafefeb8645fcc9cdea673015bf09163d1acbf8648d25d2cf5";

// The setup tool signs a specific device number and label on the owner's PC.
const PUBLIC_POINT = "d8e8cccf518b25cf8a041a65d5fedbee301cd73748cf7c29730ff7f3bfceb28a7d19b27b751451c827638c85b6c2d1fd676d02dc9a9d75e026277a29b417f898";
const coordinate = hex => Buffer.from(hex, "hex").toString("base64url");
const issuer = createPublicKey({ format: "jwk", key: {
  kty: "EC", crv: "P-256", x: coordinate(PUBLIC_POINT.slice(0, 64)), y: coordinate(PUBLIC_POINT.slice(64))
} });

function deviceFor(key) {
  if (typeof key !== "string" || key.length > 180) return null;
  if (/^[0-9a-f]{64}$/.test(key) &&
      timingSafeEqual(Buffer.from(digest(key)), Buffer.from(DEVICE))) return { legacy: true };
  const match = /^d2\.(0|[1-9][0-9]{0,9})\.([A-Za-z0-9][A-Za-z0-9_-]{0,31})\.([a-f0-9]{128})$/.exec(key);
  if (!match) return null;
  const [, id, name, signature] = match;
  const disabled = (process.env.FTAM_D_DISABLED_IDS || "").split(",").map(x => x.trim());
  if (Number(id) > 2147483647 || disabled.includes(id)) return null;
  if (!verify("sha256", Buffer.from("ftam-d/v2/" + id + "." + name),
      { key: issuer, dsaEncoding: "ieee-p1363" }, Buffer.from(signature, "hex"))) return null;
  return { id: Number(id), label: name.replaceAll("_", " ") + " (#" + id + ")" };
}

// The public installer contains no names, device codes or Discord credentials.
const client = String.raw`local mode, source = ...
local id = os.getComputerID()
local url = "https://mc-relay-lpf4.vercel.app/api/ftam-d"
local auth, count = "/ftamd.key", "/ftamd.boot"
local function get(path)
  local f = assert(fs.open(path,"r"))
  local s = f.readAll()
  f.close()
  return s
end
local function put(path,s)
  local f = assert(fs.open(path,"w"))
  f.write(s)
  f.close()
  assert(get(path)==s,"Write failed")
end
local function identify(key)
  local machine, name = key:match("^d2%.(%d+)%.([%w_%-]+)%.%x+$")
  assert(machine and name,"Invalid setup code")
  assert(tonumber(machine)==id,"Code is for another computer")
  return (name:gsub("_"," ")).." (#"..id..")"
end
local function legacy(key)
  return #key==64 and key:match("^%x+$")
end
local function send(key,n,pulse)
  local prefix = legacy(key) and "" or '"id":'..id..','
  local extra = pulse and ',"pulse":'..pulse or ""
  local body = '{'..prefix..'"boot":'..n..extra..'}'
  local r = http.post(url,body,{["Content-Type"]="application/json",["x-auth"]=key})
  if not r then return false end
  local reply = r.readAll()
  r.close()
  return reply=="d-ok-"..n..(pulse and "-"..pulse or "")
end
if mode=="upgrade-d3" and source then
  local old = get("/startup"):gsub("\r\n","\n"):gsub("\n+$","")
  local hash = 0
  for i=1,#old do hash=(hash*131+old:byte(i))%2147483647 end
  local key = get(auth)
  if legacy(key) then
    assert(#old==1046 and hash==2007365433,"Unexpected original startup")
  else
    identify(key)
    assert(#old==1973 and hash==344202048,"Unexpected named startup")
  end
  assert(tonumber(get(count)),"Missing boot counter")
  local bak,tmp="/startup.before30","/ftamd.tmp"
  assert(not fs.exists(bak) and not fs.exists(tmp),"Backup or temp exists")
  put(tmp,source)
  fs.move("/startup",bak)
  local ok=pcall(fs.move,tmp,"/startup")
  if not ok or not fs.exists("/startup") then
    if not fs.exists("/startup") then fs.move(bak,"/startup") end
    error("Upgrade failed")
  end
  assert(get("/startup")==source,"Startup mismatch")
  print("Backup verified. Rebooting.")
  sleep(1)
  os.reboot()
  return
end
if mode=="install-d3" and source then
  for _,p in ipairs({"/startup","/startup.lua",auth,count,"/ftamd.tmp"}) do
    assert(not fs.exists(p),"Already exists: "..p)
  end
  print("Computer #"..id.." | paste device code")
  local key = read("*")
  local name = identify(key)
  assert(send(key,0),"Check code or connection. No changes.")
  put("/ftamd.tmp",source)
  put(auth,key)
  fs.move("/ftamd.tmp","/startup")
  print(name.." installed. Restarting.")
  sleep(1)
  os.reboot()
  return
end
local key = get(auth)
local name = legacy(key) and "ComputerCraft d" or identify(key)
local n = (fs.exists(count) and assert(tonumber(get(count)),"Invalid boot count") or 0)+1
put(count,tostring(n))
print(name.." | boot "..n)
local start = os.clock()
local function deliver(pulse)
  local ok, result = pcall(send,key,n,pulse)
  if not ok and tostring(result):find("Terminated",1,true) then error("Terminated",0) end
  return ok and result
end
local function waitUntil(t)
  local delay = t-os.clock()
  if delay>0 then sleep(delay) end
end
local sent = deliver()
for _,at in ipairs({5,15}) do
  if sent or os.clock()-start>=25 then break end
  waitUntil(start+at)
  sent = deliver()
end
print(sent and "Discord d confirmed | boot "..n or "No boot receipt")
print("Heartbeats every 30s while loaded.")
local pulse = 0
while true do
  pulse = math.max(pulse+1,math.floor((os.clock()-start)/30)+1)
  waitUntil(start+pulse*30)
  local ok = deliver(pulse)
  print((ok and "Discord d confirmed" or "No receipt").." | "..(pulse*30).."s")
end`;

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
    if (new URL(req.url || "/", "https://local.invalid").searchParams.get("client") === "3") {
      res.setHeader("Content-Type", "text/plain; charset=utf-8");
      return reply(200, client);
    }
    return reply(200, "ftam-d-v1");
  }
  if (req.method !== "POST") return reply(405, "POST only");
  const device = deviceFor(req.headers["x-auth"]);
  if (!device) return reply(403, "Denied");
  // The request body cannot select a name, a message or a destination.
  const body = req.body;
  const periodic = body != null && Object.hasOwn(body, "pulse");
  if (periodic && (!Number.isSafeInteger(body.pulse) || body.pulse < 1 ||
      body.pulse > 2147483647 || body.boot === 0)) return reply(400, "Invalid pulse");
  const fields = (device.legacy ? 1 : 2) + (periodic ? 1 : 0);
  if (!body || Object.keys(body).length !== fields || (!device.legacy && body.id !== device.id) ||
      !Number.isSafeInteger(body.boot) || body.boot < (device.legacy ? 1 : 0) ||
      body.boot > 2147483647) return reply(400, "Invalid boot");
  // A new computer verifies its code before writing startup. This sends no alert.
  if (body.boot === 0) return reply(200, "d-ok-0");
  const site = device.legacy ? (hasLabel ? label : "ComputerCraft d") : device.label;
  const content = periodic
    ? "[STILL LOADED] " + site + " - " + body.pulse * 30 + "s since startup."
    : device.legacy && body.boot <= 2
    ? "[SETUP " + body.boot + "/2] ComputerCraft d - " +
      (body.boot === 1 ? "in-game startup verified." : "automatic restart verified.")
    : "[BOOT] " + site + " - possible chunk load or computer reboot.";
  const identity = device.legacy ? DEVICE : "cc-" + device.id;
  const event = String(body.boot) + (periodic ? "-" + body.pulse : "");
  const nonce = digest("ftam-d/" + identity + "/" + event).slice(0, 24);
  try {
    const r = await fetch("https://discord.com/api/v10/channels/" + channel + "/messages", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(8000),
      headers: {
        "Content-Type": "application/json",
        "Authorization": "Bot " + process.env.DISCORD_BOT_TOKEN
      },
      body: JSON.stringify({ content, nonce, enforce_nonce: true, allowed_mentions: { parse: [] },
        ...(periodic ? { flags: 4096 } : {}) })
    });
    if (!r.ok) return reply(r.status === 429 ? 429 : 502, "Delivery failed");
    const posted = await r.json();
    if (posted.channel_id !== channel || posted.content !== content ||
        posted.author?.bot !== true || !posted.id) return reply(502, "No receipt");
    return reply(200, "d-ok-" + event);
  } catch {
    return reply(502, "Delivery unavailable");
  }
}
