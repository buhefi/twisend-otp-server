import crypto from "node:crypto";
import express from "express";

const app = express();

// CORS first, so even body-parse errors still carry CORS headers back to the browser.
app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

const {
  PORT = 3000,
  OTP_PEPPER,
  OTP_ENABLED = "true",
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
} = process.env;

/* ---------- Africa's Talking config (always LIVE, read from env at call time) ---------- */

const AT_ENDPOINT = "https://api.africastalking.com/version1/messaging";

function atConfig() {
  return {
    username: (process.env.AT_USERNAME || "").trim(),
    apiKey: (process.env.AT_API_KEY || "").trim(),
    senderId: (process.env.AT_SENDER_ID || "").trim(),
  };
}

function otpReady() {
  const { username, apiKey } = atConfig();
  return OTP_ENABLED === "true" && Boolean(username && apiKey && OTP_PEPPER);
}

/* ---------- Phone helpers ---------- */

// Accepts 07xx / 01xx, 7xx / 1xx (9 digits), 254..., +254..., 00254... (spaces/dashes ignored).
// Returns the internal "254XXXXXXXXX" form (kept so existing DB rows and OTP hashes still match).
function normalizeKePhone(raw) {
  if (raw === undefined || raw === null) return null;
  let digits = String(raw).replace(/\D/g, "");
  if (digits.startsWith("00254")) digits = digits.slice(2);
  if (/^0[17]\d{8}$/.test(digits)) return "254" + digits.slice(1);
  if (/^254[17]\d{8}$/.test(digits)) return digits;
  if (/^[17]\d{8}$/.test(digits)) return "254" + digits;
  return null;
}

const toE164 = (phone254) => `+${phone254}`;

function getPhoneInput(body) {
  return body?.phone ?? body?.to ?? body?.phoneNumber;
}

/* ---------- Request logging (shows up in Railway deploy logs) ---------- */

let reqCounter = 0;
app.use((req, res, next) => {
  if (req.originalUrl === "/") return next(); // skip health-check noise
  req.id = `${Date.now().toString(36)}-${(++reqCounter).toString(36)}`;
  const started = Date.now();
  const body = { ...(req.body || {}) };
  if ("code" in body) body.code = "***";
  console.log(
    `[req ${req.id}] ${req.method} ${req.originalUrl} body=${JSON.stringify(body)} ip=${
      req.headers["x-forwarded-for"] || req.ip
    }`
  );
  res.on("finish", () => {
    console.log(`[res ${req.id}] ${req.method} ${req.originalUrl} -> ${res.statusCode} in ${Date.now() - started}ms`);
  });
  next();
});

function hashOtp(phone, code) {
  return crypto
    .createHash("sha256")
    .update(`${phone}:${code}:${OTP_PEPPER}`)
    .digest("hex");
}

async function sbFetch(path, options = {}) {
  const url = `${SUPABASE_URL}/rest/v1/${path}`;
  const res = await fetch(url, {
    ...options,
    headers: {
      apikey: SUPABASE_SERVICE_ROLE_KEY,
      Authorization: `Bearer ${SUPABASE_SERVICE_ROLE_KEY}`,
      "Content-Type": "application/json",
      ...(options.headers || {}),
    },
  });
  const text = await res.text();
  let data = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
  }
  if (!res.ok) {
    throw new Error(`Supabase error ${res.status}: ${text}`);
  }
  return data;
}

/* ---------- Africa's Talking SMS ---------- */

// Per-recipient statusCode values from Africa's Talking (100-102 = accepted).
const AT_STATUS_INFO = {
  401: { name: "RiskHold", http: 502, msg: "The SMS provider put this message on hold. Please try again later." },
  402: { name: "InvalidSenderId", http: 502, msg: "The SMS sender name is not approved yet. Please contact support." },
  403: { name: "InvalidPhoneNumber", http: 422, msg: "The SMS provider rejected this phone number. Check the number and try again." },
  404: { name: "UnsupportedNumberType", http: 422, msg: "This type of number cannot receive SMS. Please use a different number." },
  405: { name: "InsufficientBalance", http: 502, msg: "SMS sending is temporarily unavailable. Please try again later or contact support." },
  406: { name: "UserInBlacklist", http: 422, msg: "This number is blocked from receiving our SMS (opted out or blacklisted at the SMS provider). Please use a different number or contact support." },
  407: { name: "CouldNotRouteMessage", http: 502, msg: "The SMS provider could not route the message to this number. Please try again shortly or use a different number." },
  500: { name: "InternalServerError", http: 502, msg: "The SMS provider had a problem. Please try again shortly." },
  501: { name: "GatewayError", http: 502, msg: "The SMS provider had a problem. Please try again shortly." },
  502: { name: "RejectedByGateway", http: 502, msg: "The SMS provider could not deliver the code. Please try again shortly." },
};

class SmsError extends Error {
  constructor(code, userMessage, { http = 502, providerStatus, providerStatusCode, providerHttpStatus, details } = {}) {
    super(userMessage);
    this.name = "SmsError";
    this.code = code;
    this.userMessage = userMessage;
    this.http = http;
    this.providerStatus = providerStatus;
    this.providerStatusCode = providerStatusCode;
    this.providerHttpStatus = providerHttpStatus;
    this.details = details;
  }
}

async function sendSmsViaAfricasTalking(phone254, message, tag = "[AT]") {
  const { username, apiKey, senderId } = atConfig();
  if (!username || !apiKey) {
    throw new SmsError("SMS_NOT_CONFIGURED", "SMS sending is not configured on the server.", { http: 503 });
  }
  if (username.toLowerCase() === "sandbox") {
    console.warn(`${tag} WARNING: AT_USERNAME is "sandbox". Live messages will NOT reach real phones. Use your live app username.`);
  }

  const to = toE164(phone254);
  const params = new URLSearchParams({ username, to, message });
  if (senderId) params.set("from", senderId);

  // Never log the message (it contains the code) or the API key.
  console.log(
    `${tag} POST ${AT_ENDPOINT} username=${username} to=${to} from=${senderId || "(default)"} apiKeyLength=${apiKey.length} messageLength=${message.length}`
  );

  let res;
  try {
    res = await fetch(AT_ENDPOINT, {
      method: "POST",
      headers: {
        apiKey,
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded",
      },
      body: params.toString(),
      signal: AbortSignal.timeout(20000),
    });
  } catch (err) {
    console.error(`${tag} network error calling Africa's Talking:`, err);
    throw new SmsError("SMS_PROVIDER_UNREACHABLE", "Could not reach the SMS provider. Please try again shortly.", {
      http: 502,
      details: String(err?.message || err),
    });
  }

  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  console.log(`${tag} response http=${res.status} body=${typeof data === "string" ? JSON.stringify(data) : JSON.stringify(data, null, 2)}`);

  // Credentials rejected (Africa's Talking answers 401 with a plain-text body)
  if (res.status === 401 || res.status === 403) {
    console.error(`${tag} AUTH FAILED: check AT_USERNAME (${username}) and AT_API_KEY on Railway. They must belong to the same live app.`);
    throw new SmsError("SMS_AUTH_FAILED", "SMS service is not configured correctly. Please contact support.", {
      http: 502,
      providerHttpStatus: res.status,
      details: data,
    });
  }

  const recipients = data?.SMSMessageData?.Recipients;
  if (!res.ok || !Array.isArray(recipients)) {
    throw new SmsError("SMS_PROVIDER_ERROR", "The SMS provider could not deliver the code. Please try again shortly.", {
      http: 502,
      providerHttpStatus: res.status,
      details: data,
    });
  }
  if (recipients.length === 0) {
    // AT answers 201 with no recipients for problems like a bad number; the reason is in Message.
    const reason = data?.SMSMessageData?.Message || "no recipients accepted";
    console.error(`${tag} no recipients accepted: ${reason}`);
    throw new SmsError("SMS_NO_RECIPIENT", "The SMS provider did not accept this phone number. Check the number and try again.", {
      http: 422,
      providerHttpStatus: res.status,
      details: data,
    });
  }

  const recipient = recipients[0];
  const statusCode = Number(recipient.statusCode);
  if (![100, 101, 102].includes(statusCode)) {
    const info = AT_STATUS_INFO[statusCode];
    console.error(`${tag} delivery rejected: statusCode=${statusCode} status=${recipient.status} number=${recipient.number}`);
    throw new SmsError(
      `SMS_${(info?.name || recipient.status || "REJECTED").toString().toUpperCase()}`,
      info?.msg || "The SMS provider could not deliver the code. Please try again shortly.",
      {
        http: info?.http ?? 502,
        providerStatus: recipient.status,
        providerStatusCode: statusCode,
        providerHttpStatus: res.status,
        details: data,
      }
    );
  }

  console.log(`${tag} accepted: status=${recipient.status} statusCode=${statusCode} messageId=${recipient.messageId} cost=${recipient.cost}`);
  return { messageId: recipient.messageId, status: recipient.status, cost: recipient.cost };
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

/* ---------- OTP SMS send limits (each SMS costs money) ---------- */

const SEND_COOLDOWN_SECONDS = 60;
const MAX_SENDS_PER_PHONE_PER_HOUR = 5;
const MAX_SENDS_PER_IP_PER_HOUR = 10;
const ipSends = new Map();

function clientIp(req) {
  return String(req.headers["x-forwarded-for"] || req.ip || "unknown").split(",")[0].trim();
}
// Returns 0 if allowed, otherwise the number of seconds the caller must wait.
function ipRetryAfter(ip) {
  const now = Date.now();
  const hits = (ipSends.get(ip) || []).filter((t) => now - t < 3600000);
  ipSends.set(ip, hits);
  return hits.length >= MAX_SENDS_PER_IP_PER_HOUR ? Math.ceil((hits[0] + 3600000 - now) / 1000) : 0;
}
const noteIpSend = (ip) => ipSends.set(ip, [...(ipSends.get(ip) || []), Date.now()]);
setInterval(() => {
  const now = Date.now();
  for (const [ip, hits] of ipSends) {
    const live = hits.filter((t) => now - t < 3600000);
    live.length ? ipSends.set(ip, live) : ipSends.delete(ip);
  }
}, 10 * 60 * 1000).unref();

const waitText = (sec) => (sec >= 90 ? `${Math.ceil(sec / 60)} minutes` : `${sec} seconds`);

/* ---------- Routes ---------- */

app.get("/", (req, res) => {
  res.json({ ok: true, service: "twisend-otp-server" });
});

app.post("/api/otp/status", async (req, res) => {
  const tag = `[otp/status ${req.id}]`;
  try {
    const rawPhone = getPhoneInput(req.body);
    const phone = normalizeKePhone(rawPhone);
    const enabled = otpReady();
    console.log(`${tag} raw=${JSON.stringify(rawPhone)} normalized=${phone ? toE164(phone) : "INVALID"} enabled=${enabled}`);

    if (!phone) {
      return res.status(400).json({ error: "Enter a valid Kenyan phone number (07... or 01...).", code: "INVALID_PHONE" });
    }

    const recentOtps = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&order=created_at.desc&limit=1`
    );

    let cooldownSeconds = 0;
    if (recentOtps?.length) {
      const lastCreated = new Date(recentOtps[0].created_at).getTime();
      const elapsedSec = Math.floor((Date.now() - lastCreated) / 1000);
      if (elapsedSec < SEND_COOLDOWN_SECONDS) cooldownSeconds = SEND_COOLDOWN_SECONDS - elapsedSec;
    }

    // Deliberately no "verified" flag: a number being verified in the database must never skip OTP on a new device.
    return res.json({ enabled, phone, cooldownSeconds });
  } catch (err) {
    console.error(`${tag} failed:`, err);
    return res.status(500).json({ error: "Unable to check OTP status right now.", code: "STATUS_FAILED" });
  }
});

app.post("/api/otp/send", async (req, res) => {
  const tag = `[otp/send ${req.id}]`;
  let otpRowId = null;
  try {
    const rawPhone = getPhoneInput(req.body);
    const phone = normalizeKePhone(rawPhone);
    console.log(`${tag} incoming raw=${JSON.stringify(rawPhone)} normalized=${phone ? toE164(phone) : "INVALID"}`);

    if (!phone) {
      return res.status(400).json({ error: "Enter a valid Kenyan phone number (07... or 01...).", code: "INVALID_PHONE" });
    }
    if (!otpReady()) {
      const { username, apiKey } = atConfig();
      console.error(
        `${tag} OTP not ready: OTP_ENABLED=${OTP_ENABLED} AT_USERNAME=${username ? "set" : "MISSING"} AT_API_KEY=${apiKey ? "set" : "MISSING"} OTP_PEPPER=${OTP_PEPPER ? "set" : "MISSING"}`
      );
      return res.status(503).json({ error: "SMS verification is not enabled yet.", code: "OTP_DISABLED" });
    }

    const ip = clientIp(req);
    const ipWait = ipRetryAfter(ip);
    if (ipWait > 0) {
      console.warn(`${tag} IP limit hit for ${ip}: wait ${ipWait}s`);
      return res.status(429).json({
        error: `Too many codes were requested from this device. Please try again in ${waitText(ipWait)}.`,
        code: "IP_LIMIT",
        retryAfterSeconds: ipWait,
      });
    }

    // Last hour of codes for this phone (oldest first): drives both the 60s cooldown and the hourly cap.
    const hourAgo = new Date(Date.now() - 3600000).toISOString();
    const recentOtps = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&created_at=gte.${encodeURIComponent(hourAgo)}&select=created_at&order=created_at.asc`
    );
    if (recentOtps?.length) {
      const lastCreated = new Date(recentOtps[recentOtps.length - 1].created_at).getTime();
      const elapsedSec = Math.floor((Date.now() - lastCreated) / 1000);
      if (elapsedSec < SEND_COOLDOWN_SECONDS) {
        console.log(`${tag} cooldown active for ${toE164(phone)}: ${SEND_COOLDOWN_SECONDS - elapsedSec}s left`);
        return res.status(429).json({
          error: `Please wait ${SEND_COOLDOWN_SECONDS - elapsedSec}s before requesting another code.`,
          code: "COOLDOWN",
          cooldownSeconds: SEND_COOLDOWN_SECONDS - elapsedSec,
        });
      }
      if (recentOtps.length >= MAX_SENDS_PER_PHONE_PER_HOUR) {
        const wait = Math.max(1, Math.ceil((new Date(recentOtps[0].created_at).getTime() + 3600000 - Date.now()) / 1000));
        console.warn(`${tag} hourly limit hit for ${toE164(phone)}: ${recentOtps.length} codes in the last hour, wait ${wait}s`);
        return res.status(429).json({
          error: `Too many codes were requested for this number. Please try again in ${waitText(wait)}.`,
          code: "HOURLY_LIMIT",
          retryAfterSeconds: wait,
        });
      }
    }
    noteIpSend(ip);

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
    otpRowId = Array.isArray(inserted) ? inserted[0]?.id ?? null : null;
    console.log(`${tag} OTP stored (row ${otpRowId ?? "?"}), sending SMS to ${toE164(phone)}`);

    const result = await sendSmsViaAfricasTalking(
      phone,
      `Your Twisend verification code is ${code}. Valid for 10 minutes.`,
      `[AT ${req.id}]`
    );

    return res.json({ sent: true, phone, expiresInSeconds: 600, messageId: result.messageId });
  } catch (err) {
    // The SMS never went out, so drop the stored code. Otherwise the 60s cooldown would block an immediate retry.
    if (otpRowId !== null) {
      try {
        await sbFetch(`otp_codes?id=eq.${otpRowId}`, { method: "DELETE" });
        console.log(`${tag} removed unsent OTP row ${otpRowId}`);
      } catch (cleanupErr) {
        console.error(`${tag} could not remove unsent OTP row ${otpRowId}:`, cleanupErr.message);
      }
    }

    if (err instanceof SmsError) {
      console.error(
        `${tag} SMS FAILED code=${err.code} providerStatus=${err.providerStatus ?? "-"} providerStatusCode=${err.providerStatusCode ?? "-"} providerHttp=${err.providerHttpStatus ?? "-"} details=${JSON.stringify(err.details ?? null)}`
      );
      return res.status(err.http).json({
        error: err.userMessage,
        code: err.code,
        provider: {
          status: err.providerStatus ?? null,
          statusCode: err.providerStatusCode ?? null,
          httpStatus: err.providerHttpStatus ?? null,
        },
      });
    }

    console.error(`${tag} unexpected failure:`, err);
    return res.status(500).json({ error: "Could not start verification right now. Please try again shortly.", code: "OTP_INTERNAL" });
  }
});

app.post("/api/otp/verify", async (req, res) => {
  const tag = `[otp/verify ${req.id}]`;
  try {
    const rawPhone = getPhoneInput(req.body);
    const phone = normalizeKePhone(rawPhone);
    const code = String(req.body?.code || "").trim();
    console.log(`${tag} raw=${JSON.stringify(rawPhone)} normalized=${phone ? toE164(phone) : "INVALID"} codeLength=${code.length}`);

    if (!phone || !/^\d{6}$/.test(code)) {
      return res.status(400).json({ error: "Enter a valid phone number and 6-digit code.", code: "INVALID_INPUT" });
    }

    const rows = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&verified_at=is.null&order=created_at.desc&limit=1`
    );
    const record = rows?.[0];

    if (!record) {
      return res.status(400).json({ error: "No active verification code found. Request a new code.", code: "NO_ACTIVE_CODE" });
    }
    if (new Date(record.expires_at).getTime() < Date.now()) {
      return res.status(400).json({ error: "That code has expired. Request a new code.", code: "CODE_EXPIRED" });
    }
    if (record.attempts >= 5) {
      return res.status(429).json({ error: "Too many wrong attempts. Request a new code.", code: "TOO_MANY_ATTEMPTS" });
    }

    const isMatch = hashOtp(phone, code) === record.code_hash;
    if (!isMatch) {
      await sbFetch(`otp_codes?id=eq.${record.id}`, {
        method: "PATCH",
        body: JSON.stringify({ attempts: record.attempts + 1 }),
      });
      console.log(`${tag} wrong code for ${toE164(phone)} (attempt ${record.attempts + 1})`);
      return res.status(401).json({ error: "Invalid verification code.", code: "WRONG_CODE" });
    }

    await sbFetch(`otp_codes?id=eq.${record.id}`, {
      method: "PATCH",
      body: JSON.stringify({ verified_at: new Date().toISOString() }),
    });

    await sbFetch(`customers?phone_number=eq.${encodeURIComponent(phone)}`, {
      method: "PATCH",
      body: JSON.stringify({ phone_verified: true }),
    });

    // Prove-this-device token. If it cannot be created the user is still verified now; they just verify again next visit.
    let deviceToken = null;
    try {
      deviceToken = await createDeviceSession(phone);
    } catch (sessErr) {
      console.error(`${tag} could not create device session:`, sessErr.message);
    }

    console.log(`${tag} verified ${toE164(phone)} deviceSession=${deviceToken ? "issued" : "NOT issued"}`);
    return res.json({ verified: true, phone, deviceToken });
  } catch (err) {
    console.error(`${tag} failed:`, err);
    return res.status(500).json({ error: "Could not verify code right now.", code: "VERIFY_FAILED" });
  }
});

// Is this device's saved token still valid for this phone? (No SMS is ever sent here.)
app.post("/api/otp/session", async (req, res) => {
  const tag = `[otp/session ${req.id}]`;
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
      }).catch((e) => console.error(`${tag} could not refresh session:`, e.message));
    }
    console.log(`${tag} ${toE164(phone)} valid=${Boolean(session)}`);
    return res.json({ valid: Boolean(session), phone });
  } catch (err) {
    console.error(`${tag} failed:`, err);
    return res.status(500).json({ error: "Could not check this device right now.", code: "SESSION_FAILED" });
  }
});

// "Not you? Tap here to change": forget this device's session on the server too.
app.post("/api/otp/logout", async (req, res) => {
  const tag = `[otp/logout ${req.id}]`;
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    const token = cleanToken(req.body?.deviceToken);
    if (phone && token) {
      await sbFetch(`device_sessions?phone=eq.${encodeURIComponent(phone)}&token_hash=eq.${hashToken(token)}`, { method: "DELETE" });
      console.log(`${tag} session removed for ${toE164(phone)}`);
    }
    return res.json({ ok: true });
  } catch (err) {
    console.error(`${tag} failed:`, err);
    return res.status(500).json({ error: "Could not sign out this device right now.", code: "LOGOUT_FAILED" });
  }
});

// Catch-all error handler (e.g. malformed JSON bodies) so every failure is logged and returns clean JSON.
app.use((err, req, res, next) => {
  console.error(`[error ${req.id || "-"}] ${req.method} ${req.originalUrl}:`, err);
  if (res.headersSent) return next(err);
  const status = err.status || err.statusCode || 500;
  res.status(status).json({
    error: err.type === "entity.parse.failed" ? "Invalid request body." : "Unexpected server error.",
    code: "SERVER_ERROR",
  });
});

process.on("unhandledRejection", (reason) => console.error("[unhandledRejection]", reason));
process.on("uncaughtException", (err) => console.error("[uncaughtException]", err));

app.listen(PORT, () => {
  const { username, apiKey, senderId } = atConfig();
  console.log(`Twisend OTP server listening on port ${PORT}`);
  console.log(
    `[config] AT endpoint=${AT_ENDPOINT} AT_USERNAME=${username || "MISSING"} AT_API_KEY=${
      apiKey ? `set (${apiKey.length} chars)` : "MISSING"
    } AT_SENDER_ID=${senderId || "(default)"} OTP_ENABLED=${OTP_ENABLED} OTP_PEPPER=${OTP_PEPPER ? "set" : "MISSING"} SUPABASE_URL=${
      SUPABASE_URL ? "set" : "MISSING"
    } SUPABASE_SERVICE_ROLE_KEY=${SUPABASE_SERVICE_ROLE_KEY ? "set" : "MISSING"}`
  );
});
