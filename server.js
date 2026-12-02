import crypto from "node:crypto";
import express from "express";

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use((req, res, next) => {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

const {
  PORT = 3000,
  AT_USERNAME,
  AT_API_KEY,
  AT_SENDER_ID = "",
  OTP_PEPPER,
  OTP_ENABLED = "true",
  SUPABASE_URL,
  SUPABASE_SERVICE_ROLE_KEY,
} = process.env;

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

app.use((req, res, next) => {
  const body = { ...(req.body || {}) };
  if ("code" in body) body.code = "***";
  console.log(`[req] ${req.method} ${req.originalUrl}`, JSON.stringify(body));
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
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    throw new Error(`Supabase error ${res.status}: ${text}`);
  }
  return data;
}

async function sendSmsViaAfricasTalking(phone254, message) {
  const endpoint = "https://api.africastalking.com/version1/messaging";

  const params = new URLSearchParams({
    username: AT_USERNAME,
    to: `+${phone254}`,
    message,
  });
  if (AT_SENDER_ID.trim()) {
    params.set("from", AT_SENDER_ID.trim());
  }

  const res = await fetch(endpoint, {
    method: "POST",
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
  console.log(`[AT] SMS response status=${res.status}:`, JSON.stringify(data, null, 2));

  const recipients = data?.SMSMessageData?.Recipients;
  const failed = Array.isArray(recipients)
    ? recipients.find((r) => r.statusCode !== undefined && ![100, 101, 102].includes(Number(r.statusCode)))
    : null;
  if (!res.ok || failed || (Array.isArray(recipients) && recipients.length === 0)) {
    const err = new Error(`Africa's Talking error ${res.status}`);
    err.atStatus = res.status;
    err.atDetails = data;
    throw err;
  }
  return data;
}

app.get("/", (req, res) => {
  res.json({ ok: true, service: "twisend-otp-server" });
});

app.post("/api/otp/status", async (req, res) => {
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    const enabled = OTP_ENABLED === "true" && Boolean(AT_USERNAME && AT_API_KEY && OTP_PEPPER);

    if (!phone) {
      return res.status(400).json({ error: "Enter a valid Kenyan phone number (07... or 01...)." });
    }

    const customers = await sbFetch(
      `customers?phone_number=eq.${encodeURIComponent(phone)}&select=phone_verified&limit=1`
    );
    const recentOtps = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&order=created_at.desc&limit=1`
    );

    let cooldownSeconds = 0;
    if (recentOtps?.length) {
      const lastCreated = new Date(recentOtps[0].created_at).getTime();
      const elapsedSec = Math.floor((Date.now() - lastCreated) / 1000);
      if (elapsedSec < 60) cooldownSeconds = 60 - elapsedSec;
    }

    return res.json({
      enabled,
      phone,
      verified: Boolean(customers?.[0]?.phone_verified),
      cooldownSeconds,
    });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Unable to check OTP status right now." });
  }
});

app.post("/api/otp/send", async (req, res) => {
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    if (!phone) {
      return res.status(400).json({ error: "Enter a valid Kenyan phone number (07... or 01...)." });
    }
    if (OTP_ENABLED !== "true" || !AT_USERNAME || !AT_API_KEY || !OTP_PEPPER) {
      return res.status(503).json({ error: "SMS OTP is not enabled yet." });
    }

    const recentOtps = await sbFetch(
      `otp_codes?phone=eq.${encodeURIComponent(phone)}&order=created_at.desc&limit=1`
    );
    if (recentOtps?.length) {
      const lastCreated = new Date(recentOtps[0].created_at).getTime();
      const elapsedSec = Math.floor((Date.now() - lastCreated) / 1000);
      if (elapsedSec < 60) {
        return res.status(429).json({
          error: `Please wait ${60 - elapsedSec}s before requesting another code.`,
          cooldownSeconds: 60 - elapsedSec,
        });
      }
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const expiresAt = new Date(Date.now() + 10 * 60 * 1000).toISOString();

    await sbFetch("otp_codes", {
      method: "POST",
      body: JSON.stringify({
        phone,
        code_hash: hashOtp(phone, code),
        expires_at: expiresAt,
        attempts: 0,
      }),
    });

    await sendSmsViaAfricasTalking(
      phone,
      `Your Twisend verification code is ${code}. Valid for 10 minutes.`
    );

    return res.json({ sent: true, phone, expiresInSeconds: 600 });
  } catch (err) {
    console.error("[send] failed:", err.message, err.atDetails ? JSON.stringify(err.atDetails, null, 2) : err);
    return res.status(502).json({
      error: "Could not send verification SMS.",
      message: err.message,
      details: err.atDetails ?? null,
    });
  }
});

app.post("/api/otp/verify", async (req, res) => {
  try {
    const phone = normalizeKePhone(getPhoneInput(req.body));
    const code = String(req.body?.code || "").trim();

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

    return res.json({ verified: true, phone });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: "Could not verify code right now." });
  }
});

app.listen(PORT, () => {
  console.log(`Twisend OTP server listening on port ${PORT}`);
});
