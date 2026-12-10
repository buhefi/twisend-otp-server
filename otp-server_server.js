import crypto from "node:crypto";
import express from "express";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const {
  PORT = 3000,
  AT_USERNAME,
  AT_API_KEY,
  AT_SENDER_ID = "",
  AT_BASE_URL, // optional override (testing only)
  OTP_PEPPER,
  OTP_ENABLED = "true",
  OTP_MAX_SENDS = "5", // max code requests per phone per window
  OTP_WINDOW_MIN = "30", // window length in minutes
  OTP_IP_MAX_SENDS = "15", // max code requests per IP per window (stops number-rotation abuse)
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
} = process.env;

/* ---------- logging (stdout = info, stderr = errors; both show in Railway Deploy Logs) ---------- */
const log = (...a) => console.log(...a);
const logErr = (...a) => console.error(...a);
process.on("unhandledRejection", (e) => logErr("[fatal] unhandledRejection:", e));
process.on("uncaughtException", (e) => logErr("[fatal] uncaughtException:", e));

/* ---------- send-attempt limiter (in memory; resets on redeploy/restart; use ONE Railway replica) ---------- */
const MAX_SENDS = Math.max(1, Number(OTP_MAX_SENDS) || 5);
const IP_MAX_SENDS = Math.max(MAX_SENDS, Number(OTP_IP_MAX_SENDS) || 15);
const WINDOW_MS = Math.max(1, Number(OTP_WINDOW_MIN) || 30) * 60 * 1000;
const hits = new Map();
function recent(key) {
  const cutoff = Date.now() - WINDOW_MS;
  const a = (hits.get(key) || []).filter((t) => t > cutoff);
  if (a.length) hits.set(key, a);
  else hits.delete(key);
  return a;
}
// seconds until `key` may send again (0 = allowed now)
function waitSeconds(key, max) {
  const a = recent(key);
  return a.length >= max ? Math.max(1, Math.ceil((a[0] + WINDOW_MS - Date.now()) / 1000)) : 0;
}
function recordHit(key) {
  const a = recent(key);
  a.push(Date.now());
  hits.set(key, a);
}
setInterval(() => { for (const k of [...hits.keys()]) recent(k); }, 10 * 60 * 1000).unref();
const clientIp = (req) => String(req.headers["x-forwarded-for"] || req.socket?.remoteAddress || "unknown").split(",")[0].trim();
const tryLaterMsg = (sec) => {
  const m = Math.ceil(sec / 60);
  return `Too many code requests for this number. Please try again in about ${m} minute${m === 1 ? "" : "s"}.`;
};

// Africa's Talking: live mode uses your real username (e.g. TWISEND); only the username "sandbox" uses the sandbox host.
const AT_SANDBOX = String(AT_USERNAME || "").toLowerCase() === "sandbox";
const AT_ENDPOINT =
  (AT_BASE_URL || (AT_SANDBOX ? "https://api.sandbox.africastalking.com" : "https://api.africastalking.com")) +
  "/version1/messaging";

log(
  `[config] limit=${MAX_SENDS}/${WINDOW_MS / 60000}min per phone, ${IP_MAX_SENDS} per IP mode=${AT_SANDBOX ? "SANDBOX" : "LIVE"} endpoint=${AT_ENDPOINT} ` +
    `AT_USERNAME=${AT_USERNAME ? JSON.stringify(AT_USERNAME) : "MISSING"} ` +
    `AT_API_KEY=${AT_API_KEY ? `set(len ${AT_API_KEY.length})` : "MISSING"} ` +
    `AT_SENDER_ID=${AT_SENDER_ID.trim() ? JSON.stringify(AT_SENDER_ID.trim()) : "(none, default shared sender)"} ` +
    `OTP_PEPPER=${OTP_PEPPER ? "set" : "MISSING"} OTP_ENABLED=${OTP_ENABLED} ` +
    `SUPABASE_URL=${SUPABASE_URL ? "set" : "MISSING"} SUPABASE_SERVICE_ROLE_KEY=${SUPABASE_SERVICE_ROLE_KEY ? "set" : "MISSING"}`
);

function normalizeKePhone(raw) {
  if (!raw || typeof raw !== "string") return null;
  const digits = raw.replace(/\D/g, "");
  if (/^0[17]\d{8}$/.test(digits)) return "254" + digits.slice(1);
  if (/^254[17]\d{8}$/.test(digits)) return digits;
  return null;
}

function getPhoneInput(body) {
  return body?.phone ?? body?.to ?? body?.phoneNumber;
}

// request + response logging (OTP codes are never logged)
app.use((req, res, next) => {
  const started = Date.now();
  const body = { ...(req.body || {}) };
  if ("code" in body) body.code = "***";
  if ("deviceToken" in body) body.deviceToken = "***";
  log(`[req] ${req.method} ${req.originalUrl}`, JSON.stringify(body));
  res.on("finish", () => log(`[res] ${req.method} ${req.originalUrl} -> ${res.statusCode} (${Date.now() - started}ms)`));
  next();
});

function hashOtp(phone, code) {
  return crypto.createHash("sha256").update(`${phone}:${code}:${OTP_PEPPER}`).digest("hex");
}

async function sbFetch(path, options = {}) {
  const url = `${SUPABASE_URL}/rest/v1/${path}`;
  const res = await fetch(url, {
    ...options,
    signal: AbortSignal.timeout(15000),
    headers: {
      apikey: SUPABASE_SERVICE_ROLE_KEY,
      Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  if (!res.ok) throw new Error(`Supabase error ${res.status}: ${text.slice(0, 300)}`);
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    return null;
  }
}

/* ---------- Device sessions (proof that THIS device passed OTP for a phone) ---------- */

// After a correct OTP the server issues a random token. The browser keeps it in localStorage; only a hash is stored here.
// A phone number that is merely "verified in the database" never skips OTP on a new device.
const SESSION_DAYS = 180;
const MAX_SESSIONS_PER_PHONE = 5;
const hashToken = (t) => crypto.createHash("sha256").update(`${t}:${OTP_PEPPER}`).digest("hex");
const cleanToken = (raw) => {
  const t = typeof raw === "string" ? raw.trim() : "";
  return /^[A-Za-z0-9_-]{32,128}$/.test(t) ? t : null;
};
const sessionExpiry = () => new Date(Date.now() + SESSION_DAYS * 24 * 60 * 60 * 1000).toISOString();

async function createDeviceSession(phone) {
  const token = crypto.randomBytes(32).toString("base64url");
  await sbFetch("device_sessions", {
    method: "POST",
    body: JSON.stringify({ phone, token_hash: hashToken(token), expires_at: sessionExpiry() }),
  });
  // Keep only the newest sessions for a phone so old devices drop off.
  const old = await sbFetch(
    `device_sessions?phone=eq.${encodeURIComponent(phone)}&select=id&order=created_at.desc&offset=${MAX_SESSIONS_PER_PHONE}`
  );
  if (Array.isArray(old) && old.length) {
    await sbFetch(`device_sessions?id=in.(${old.map((r) => r.id).join(",")})`, { method: "DELETE" });
  }
  return token;
}

async function findDeviceSession(phone, token) {
  if (!token) return null;
  const rows = await sbFetch(
    `device_sessions?phone=eq.${encodeURIComponent(phone)}&token_hash=eq.${hashToken(token)}&expires_at=gt.${encodeURIComponent(
      new Date().toISOString()
    )}&select=id&limit=1`
  );
  return rows?.[0] ?? null;
}

/* Africa's Talking per-recipient status codes -> clear message for the app + HTTP status for the response */
const AT_CODES = {
  401: { http: 503, code: "provider_risk_hold", error: "SMS is temporarily on hold at the provider. Please WhatsApp us on 0716 773 258." },
  402: { http: 503, code: "invalid_sender_id", error: "SMS sender name is not approved yet. Please WhatsApp us on 0716 773 258." },
  403: { http: 400, code: "invalid_phone_number", error: "That phone number was not accepted by the SMS provider. Check the number and try again." },
  404: { http: 400, code: "unsupported_number_type", error: "That number cannot receive SMS from us. Please use a Kenyan mobile number." },
  405: { http: 503, code: "provider_insufficient_balance", error: "SMS service is temporarily unavailable. Please WhatsApp us on 0716 773 258." },
  406: { http: 422, code: "recipient_blocked", error: "This number cannot receive our SMS right now (it is on a carrier or SMS provider opt-out/block list). Try another number, or WhatsApp us on 0716 773 258." },
  407: { http: 502, code: "provider_could_not_route", error: "The SMS provider could not route the message to this number. Please try again shortly." },
  500: { http: 502, code: "provider_internal_error", error: "The SMS provider had an error. Please try again shortly." },
  501: { http: 502, code: "provider_gateway_error", error: "The SMS provider had a gateway error. Please try again shortly." },
  502: { http: 502, code: "provider_rejected", error: "The SMS provider rejected the message. Please try again shortly." },
};

async function sendSmsViaAfricasTalking(phone254, message) {
  const params = new URLSearchParams({ username: AT_USERNAME, to: `+${phone254}`, message });
  if (AT_SENDER_ID.trim()) params.set("from", AT_SENDER_ID.trim());

  log(`[AT] POST ${AT_ENDPOINT} username=${AT_USERNAME} to=+${phone254} from=${AT_SENDER_ID.trim() || "(default)"}`);
  const res = await fetch(AT_ENDPOINT, {
    method: "POST",
    signal: AbortSignal.timeout(20000),
    headers: {
      apiKey: AT_API_KEY,
      Accept: "application/json",
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: params.toString(),
  });

  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  log(`[AT] response http=${res.status} body=${typeof data === "string" ? data.slice(0, 500) : JSON.stringify(data)}`);

  // HTTP-level failure (wrong API key / username, bad request, AT outage). AT answers 201 when it accepted the request.
  if (!res.ok) {
    const err = new Error(`Africa's Talking rejected the request (HTTP ${res.status})`);
    err.httpStatus = res.status === 401 ? 502 : 502;
    err.publicCode = res.status === 401 ? "provider_auth_failed" : "provider_http_error";
    err.publicError =
      res.status === 401
        ? "SMS provider login failed on our server (invalid AT_USERNAME / AT_API_KEY). Please WhatsApp us on 0716 773 258."
        : "The SMS provider is not responding correctly. Please try again shortly.";
    err.atStatus = res.status;
    err.atDetails = data;
    throw err;
  }

  const recipients = data?.SMSMessageData?.Recipients;
  if (!Array.isArray(recipients) || recipients.length === 0) {
    const err = new Error(`Africa's Talking returned no recipients: ${data?.SMSMessageData?.Message || "unknown"}`);
    err.httpStatus = 502;
    err.publicCode = "provider_no_recipients";
    err.publicError = "The SMS provider did not accept the number. Please check it and try again.";
    err.atStatus = res.status;
    err.atDetails = data;
    throw err;
  }
  const failed = recipients.find((r) => ![100, 101, 102].includes(Number(r.statusCode)));
  if (failed) {
    const m = AT_CODES[Number(failed.statusCode)] || {
      http: 502,
      code: "provider_failed",
      error: "The SMS provider could not deliver the code. Please try again shortly.",
    };
    const err = new Error(`Africa's Talking recipient status ${failed.statusCode} ${failed.status}`);
    err.httpStatus = m.http;
    err.publicCode = m.code;
    err.publicError = m.error;
    err.atStatus = res.status;
    err.atDetails = { statusCode: failed.statusCode, status: failed.status, number: failed.number, message: data?.SMSMessageData?.Message };
    throw err;
  }
  return data;
}

app.get("/", (req, res) => {
  res.json({ ok: true, service: "twisend-otp-server" });
});

app.post("/api/otp/status", async (req, res) => {
  try {
    const raw = getPhoneInput(req.body);
    const phone = normalizeKePhone(raw);
    const enabled = OTP_ENABLED === "true" && Boolean(AT_USERNAME && AT_API_KEY && OTP_PEPPER);
    log(`[status] raw=${JSON.stringify(raw)} normalized=${phone ? "+" + phone : "INVALID"} enabled=${enabled}`);

    if (!phone) {
      return res.status(400).json({ error: "Enter a valid Kenyan phone number (07... or 01...)." });
    }

    const recentOtps = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&order=created_at.desc&limit=1`
    );

    let cooldownSeconds = 0;
    if (recentOtps?.length) {
      const lastCreated = new Date(recentOtps[0].created_at).getTime();
      const elapsedSec = Math.floor((Date.now() - lastCreated) / 1000);
      if (elapsedSec < 60) cooldownSeconds = 60 - elapsedSec;
    }

    const blockedFor = waitSeconds("p:" + phone, MAX_SENDS);
    return res.json({
      enabled,
      phone,
      // Deliberately no "verified" flag: a number verified in the database must never skip OTP on a new device.
      cooldownSeconds,
      blocked: blockedFor > 0,
      retryAfterSeconds: blockedFor,
    });
  } catch (err) {
    logErr("[status] failed:", err.message);
    return res.status(500).json({ error: "Unable to check OTP status right now." });
  }
});

app.post("/api/otp/send", async (req, res) => {
  let otpRowId = null;
  let phone = null;
  try {
    const raw = getPhoneInput(req.body);
    phone = normalizeKePhone(raw);
    log(`[send] raw=${JSON.stringify(raw)} normalized=${phone ? "+" + phone : "INVALID"}`);
    if (!phone) {
      return res.status(400).json({ error: "Enter a valid Kenyan phone number (07... or 01...).", code: "invalid_phone_number" });
    }
    if (OTP_ENABLED !== "true" || !AT_USERNAME || !AT_API_KEY || !OTP_PEPPER) {
      logErr(`[send] SMS OTP disabled: OTP_ENABLED=${OTP_ENABLED} AT_USERNAME=${Boolean(AT_USERNAME)} AT_API_KEY=${Boolean(AT_API_KEY)} OTP_PEPPER=${Boolean(OTP_PEPPER)}`);
      return res.status(503).json({ error: "SMS OTP is not enabled yet.", code: "otp_disabled" });
    }

    const recentOtps = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&order=created_at.desc&limit=1`
    );
    if (recentOtps?.length) {
      const lastCreated = new Date(recentOtps[0].created_at).getTime();
      const elapsedSec = Math.floor((Date.now() - lastCreated) / 1000);
      if (elapsedSec < 60) {
        log(`[send] cooldown active for +${phone}: ${60 - elapsedSec}s left`);
        return res.status(429).json({
          error: `Please wait ${60 - elapsedSec}s before requesting another code.`,
          code: "cooldown",
          cooldownSeconds: 60 - elapsedSec,
        });
      }
    }

    // Attempt limit: counts every request that gets this far (SMS success OR failure), per phone and per IP.
    const ip = clientIp(req);
    const wait = Math.max(waitSeconds("p:" + phone, MAX_SENDS), waitSeconds("i:" + ip, IP_MAX_SENDS));
    if (wait > 0) {
      logErr(`[send] RATE LIMITED +${phone} ip=${ip}: retry in ${wait}s`);
      res.setHeader("Retry-After", String(wait));
      return res.status(429).json({
        error: tryLaterMsg(wait),
        code: "too_many_attempts",
        retryAfterSeconds: wait,
      });
    }
    recordHit("p:" + phone);
    recordHit("i:" + ip);
    log(`[send] attempt ${recent("p:" + phone).length}/${MAX_SENDS} for +${phone} in the last ${WINDOW_MS / 60000} min`);

    const code = String(crypto.randomInt(100000, 1000000));
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    const inserted = await sbFetch("otp_codes", {
      method: "POST",
      headers: { Prefer: "return=representation" },
      body: JSON.stringify({
        phone,
        code_hash: hashOtp(phone, code),
        expires_at: expiresAt,
        attempts: 0,
      }),
    });
    otpRowId = inserted?.[0]?.id ?? null;
    log(`[send] stored OTP row id=${otpRowId} for +${phone}; calling Africa's Talking`);

    await sendSmsViaAfricasTalking(phone, `Your Twisend verification code is ${code}. Valid for 10 minutes.`);

    log(`[send] SMS accepted by Africa's Talking for +${phone}`);
    return res.json({ sent: true, phone, expiresInSeconds: 600 });
  } catch (err) {
    logErr(
      `[send] FAILED for ${phone ? "+" + phone : "?"}: ${err.message}`,
      err.atDetails ? `| AT details: ${JSON.stringify(err.atDetails)}` : `| ${err.stack || err}`
    );
    // The SMS never went out, so remove the unused code. Otherwise the 60-second cooldown would block the user's retry.
    if (otpRowId) {
      try {
        await sbFetch(`otp_codes?id=eq.${otpRowId}`, { method: "DELETE" });
        log(`[send] removed unused OTP row id=${otpRowId}`);
      } catch (e) {
        logErr("[send] could not remove unused OTP row:", e.message);
      }
    }
    const status = err.httpStatus || 502;
    return res.status(status).json({
      error: err.publicError || "Could not send verification SMS. Please try again shortly.",
      code: err.publicCode || "send_failed",
      message: err.message,
      provider: err.atDetails ?? null,
    });
  }
});

app.post("/api/otp/verify", async (req, res) => {
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    const code = String(req.body?.code || "").trim();
    log(`[verify] normalized=${phone ? "+" + phone : "INVALID"} codeFormatOk=${/^\d{6}$/.test(code)}`);

    if (!phone || !/^\d{6}$/.test(code)) {
      return res.status(400).json({ error: "Enter a valid phone number and 6-digit code." });
    }

    const rows = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&verified_at=is.null&order=created_at.desc&limit=1`
    );
    const record = rows?.[0];

    if (!record) {
      return res.status(400).json({ error: "No active verification code found. Request a new code." });
    }
    if (new Date(record.expires_at).getTime() < Date.now()) {
      return res.status(400).json({ error: "That code has expired. Request a new code." });
    }
    if (record.attempts >= 5) {
      return res.status(429).json({ error: "Too many wrong attempts. Request a new code." });
    }

    const isMatch = hashOtp(phone, code) === record.code_hash;
    if (!isMatch) {
      await sbFetch(`otp_codes?id=eq.${record.id}`, {
        method: "PATCH",
        body: JSON.stringify({ attempts: record.attempts + 1 }),
      });
      log(`[verify] wrong code for +${phone} (attempt ${record.attempts + 1})`);
      return res.status(401).json({ error: "Invalid verification code." });
    }

    await sbFetch(`otp_codes?id=eq.${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ verified_at: new Date().toISOString() }),
    });

    await sbFetch(`customers?phone_number=eq.${encodeURIComponent(phone)}`, {
      method: "PATCH",
      body: JSON.stringify({ phone_verified: true }),
    });

    let deviceToken = null;
    try {
      deviceToken = await createDeviceSession(phone);
    } catch (sessErr) {
      logErr("[verify] could not create device session:", sessErr.message);
    }
    log(`[verify] +${phone} verified deviceSession=${deviceToken ? "issued" : "NOT issued"}`);
    return res.json({ verified: true, phone, deviceToken });
  } catch (err) {
    logErr("[verify] failed:", err.message);
    return res.status(500).json({ error: "Could not verify code right now." });
  }
});

// Is this device's saved token still valid for this phone? (No SMS is ever sent here.)
app.post("/api/otp/session", async (req, res) => {
  const tag = "[session]";
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    const token = cleanToken(req.body?.deviceToken);
    if (!phone) return res.status(400).json({ error: "Enter a valid Kenyan phone number.", code: "INVALID_PHONE" });
    const session = await findDeviceSession(phone, token);
    if (session) {
      // Sliding expiry: a device that keeps coming back stays remembered.
      sbFetch(`device_sessions?id=eq.${session.id}`, {
        method: "PATCH",
        body: JSON.stringify({ last_seen_at: new Date().toISOString(), expires_at: sessionExpiry() }),
      }).catch((e) => logErr(`${tag} could not refresh session:`, e.message));
    }
    log(`${tag} ${"+"+phone} valid=${Boolean(session)}`);
    return res.json({ valid: Boolean(session), phone });
  } catch (err) {
    logErr(`${tag} failed:`, err.message);
    return res.status(500).json({ error: "Could not check this device right now.", code: "SESSION_FAILED" });
  }
});

// "Not you? Tap here to change": forget this device's session on the server too.
app.post("/api/otp/logout", async (req, res) => {
  const tag = "[logout]";
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    const token = cleanToken(req.body?.deviceToken);
    if (phone && token) {
      await sbFetch(`device_sessions?phone=eq.${encodeURIComponent(phone)}&token_hash=eq.${hashToken(token)}`, { method: "DELETE" });
      log(`${tag} session removed for ${"+"+phone}`);
    }
    return res.json({ ok: true });
  } catch (err) {
    logErr(`${tag} failed:`, err.message);
    return res.status(500).json({ error: "Could not sign out this device right now.", code: "LOGOUT_FAILED" });
  }
});

/* ---------- Delivery SMS (rider actions in the Staff app) ----------
   POST /api/order-sms  { order_id, event }   Authorization: Bearer <staff access token>
   The message text is fixed here, never taken from the request. The database confirms the caller is the
   assigned rider (or admin), that the event really happened in the last 3 hours, and that it was not
   already sent (public.tw_sms_claim / tw_sms_result). */
const SMS_TEXT = {
  pickup_arrived: {
    sender: "TWISEND: Your rider has arrived at pickup. No waiting fees.",
  },
  dropoff_arrived: {
    recipient: "TWISEND: Your rider has arrived at your drop-off location",
    sender: "TWISEND: Rider has arrived at drop-off. No waiting fees.",
  },
  recipient_unreachable: {
    sender:
      "TWISEND Alert: Recipient is not picking calls at drop-off. Please call them or reply if rider should leave parcel with gateman/security. No waiting fees.",
  },
};

async function staffUserId(req) {
  const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization || ""));
  if (!m) return null;
  const r = await fetch(`${SUPABASE_URL}/auth/v1/user`, {
    signal: AbortSignal.timeout(10000),
    headers: { apikey: SUPABASE_SERVICE_ROLE_KEY, Authorization: `Bearer ${m[1]}` },
  });
  if (!r.ok) return null;
  const u = await r.json().catch(() => null);
  return u?.id || null;
}

app.post("/api/order-sms", async (req, res) => {
  const orderId = String(req.body?.order_id || "");
  const event = String(req.body?.event || "");
  try {
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(orderId) || !SMS_TEXT[event]) {
      return res.status(400).json({ error: "invalid_request" });
    }
    if (!AT_USERNAME || !AT_API_KEY || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
      return res.status(503).json({ error: "sms_not_configured" });
    }
    const uid = await staffUserId(req);
    if (!uid) return res.status(401).json({ error: "unauthorized" });
    const ip = clientIp(req);
    if (waitSeconds("o:" + uid, 120) > 0) return res.status(429).json({ error: "too_many_requests" });
    recordHit("o:" + uid);

    const claim = await sbFetch("rpc/tw_sms_claim", {
      method: "POST",
      body: JSON.stringify({ p_order: orderId, p_event: event, p_user: uid }),
    });
    if (!claim?.ok) {
      log(`[order-sms] skipped order=${orderId} event=${event} reason=${claim?.reason}`);
      return res.status(claim?.reason === "already_sent" ? 200 : 403).json({ sent: false, reason: claim?.reason || "denied" });
    }

    const tpl = SMS_TEXT[event];
    const targets = [];
    if (tpl.recipient) {
      const to = normalizeKePhone(claim.recipient_phone || "");
      if (to) targets.push(["recipient", to, tpl.recipient]);
    }
    const sender = normalizeKePhone(claim.sender_phone || "");
    if (tpl.sender && sender) targets.push(["sender", sender, tpl.sender]);

    const out = {};
    for (const [who, to, text] of targets) {
      try {
        await sendSmsViaAfricasTalking(to, text);
        out[who] = "sent";
      } catch (e) {
        out[who] = e.publicCode || "failed";
        logErr(`[order-sms] ${who} SMS failed order=${orderId} event=${event}: ${e.message}`);
      }
    }
    const ok = Object.values(out).some((v) => v === "sent");
    await sbFetch("rpc/tw_sms_result", {
      method: "POST",
      body: JSON.stringify({ p_order: orderId, p_event: event, p_ok: ok, p_detail: JSON.stringify(out) }),
    }).catch((e) => logErr("[order-sms] could not record result:", e.message));
    log(`[order-sms] order=${orderId} event=${event} ip=${ip} result=${JSON.stringify(out)}`);
    return res.json({ sent: ok, result: out });
  } catch (err) {
    logErr("[order-sms] failed:", err.message);
    return res.status(500).json({ error: "sms_failed" });
  }
});

app.listen(PORT, () => {
  log(`Twisend OTP server listening on port ${PORT}`);
});
