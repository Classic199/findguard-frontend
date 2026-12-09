const express = require("express");
const cors = require("cors");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

const ADMIN_SECRET = process.env.ADMIN_SECRET || "KSL_Seed_9842_Admin";
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || "khalid.admin@khalidsec.lab").trim().toLowerCase();
const ADMIN_PLAIN = process.env.ADMIN_PASSWORD || "Kh@lidSec#2026!Lab";

app.disable("x-powered-by");
app.set("trust proxy", true);

app.use((_, res, next) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  next();
});

app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }));
app.use(express.json({ limit: "64kb" }));

const accountsByEmail = new Map();
const sessionsByToken = new Map();
const loginAttempts = new Map();
const telemetryLogs = [];
const findings = [];

function getIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (typeof xf === "string" && xf.trim()) return xf.split(",")[0].trim();
  return (req.ip || "").replace(/^::ffff:/, "") || "unknown";
}

function hashSecret(secret, salt) {
  const s = salt || crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(String(secret), s, 64).toString("hex");
  return `${s}:${derived}`;
}

function verifySecret(secret, stored) {
  const parts = String(stored || "").split(":");
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  const actualBuf = crypto.scryptSync(String(secret), salt, 64);
  const expectedBuf = Buffer.from(expectedHex, "hex");
  if (actualBuf.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(actualBuf, expectedBuf);
}

function equalText(a, b) {
  const ba = Buffer.from(String(a || ""));
  const bb = Buffer.from(String(b || ""));
  if (ba.length !== bb.length || ba.length === 0) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function pushLog(req, user, platform, action, detail, statusCode) {
  telemetryLogs.unshift({
    id: crypto.randomBytes(5).toString("hex"),
    ts: new Date().toISOString(),
    ip: getIp(req),
    userId: user ? user.id : "GUEST",
    username: user ? user.username : "guest",
    role: user ? user.role : "GUEST",
    platform: platform || "AUTH",
    action,
    detail,
    statusCode
  });
  if (telemetryLogs.length > 1000) telemetryLogs.length = 1000;
}

function makeWorkspace(userId, username) {
  return {
    status: "ACTIVE",
    ledger: { balance: 100, reserved: 0, state: "IDLE", settledCount: 0 },
    org: {
      orgId: "ORG-" + crypto.randomBytes(2).toString("hex").toUpperCase(),
      activeContext: "MEMBER",
      records: {
        [userId]: { owner: userId, scope: "MEMBER", label: "Workspace Record (" + username + ")" },
        "RESTRICTED-CTX-01": { owner: "VAULT_CORE", scope: "ELEVATED", label: "Protected Context Resource" }
      }
    },
    pipeline: {
      stage: "DRAFT",
      stepToken: crypto.randomBytes(4).toString("hex"),
      completedRuns: 0
    }
  };
}

function ensureAdminAccount() {
  if (!accountsByEmail.has(ADMIN_EMAIL)) {
    accountsByEmail.set(ADMIN_EMAIL, {
      id: "ADM-001",
      username: "khalid_sec",
      email: ADMIN_EMAIL,
      passwordHash: hashSecret(ADMIN_PLAIN),
      role: "ADMIN",
      createdAt: new Date().toISOString(),
      workspace: null
    });
  }
}
ensureAdminAccount();

function isRateLimited(ip) {
  const now = Date.now();
  const windowMs = 60 * 1000;
  const maxTries = 12;
  const list = (loginAttempts.get(ip) || []).filter(t => now - t < windowMs);
  if (list.length >= maxTries) {
    loginAttempts.set(ip, list);
    return true;
  }
  list.push(now);
  loginAttempts.set(ip, list);
  return false;
}

function readToken(req) {
  const auth = req.headers.authorization || "";
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim();
  const ck = req.headers.cookie || "";
  const m = ck.match(/(?:^|;\s*)ksl_session=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

function requireAuth(req, res, next) {
  const tok = readToken(req);
  const user = sessionsByToken.get(tok);
  if (!user) {
    pushLog(req, null, "AUTH", "UNAUTHENTICATED", "Missing or invalid session token", 401);
    return res.status(401).json({ error: "Ingia kwanza (Log In / Sign Up)." });
  }
  if (user.role === "STUDENT" && user.workspace.status !== "ACTIVE") {
    pushLog(req, user, "AUTH", "BLOCKED", "Account status: " + user.workspace.status, 403);
    return res.status(403).json({ error: "Akaunti ipo " + user.workspace.status + "." });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  const seedHdr = String(req.headers["x-admin-key"] || req.headers["x-seed-key"] || "");
  if (equalText(seedHdr, ADMIN_SECRET)) return next();
  if (req.user && req.user.role === "ADMIN") return next();
  pushLog(req, req.user || null, "ADMIN", "FORBIDDEN", "Admin privileges required", 403);
  return res.status(403).json({ error: "Ufikiaji wa Admin unahitajika." });
}

app.get("/health", (_, res) => res.json({ ok: true, lab: "KHALIDSEC_LAB" }));

app.post("/api/v1/auth/signup", (req, res) => {
  const ip = getIp(req);
  if (isRateLimited(ip)) return res.status(429).json({ error: "Majaribio mengi sana. Subiri kidogo." });

  const username = String(req.body.username || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  if (!username || !email || password.length < 6) {
    return res.status(400).json({ error: "Weka username, email, na password (angalau herufi 6)." });
  }
  if (email === ADMIN_EMAIL || accountsByEmail.has(email)) {
    return res.status(409).json({ error: "Email hii haiwezi kutumika au tayari ipo." });
  }

  const id = "STU-" + crypto.randomBytes(3).toString("hex").toUpperCase();
  const user = {
    id,
    username,
    email,
    passwordHash: hashSecret(password),
    role: "STUDENT",
    createdAt: new Date().toISOString(),
    workspace: makeWorkspace(id, username)
  };
  accountsByEmail.set(email, user);

  const token = "KSL_" + crypto.randomBytes(18).toString("hex");
  sessionsByToken.set(token, user);
  res.cookie("ksl_session", token, { httpOnly: false, sameSite: "lax", maxAge: 86400000 });
  pushLog(req, user, "AUTH", "SIGNUP", "New student registered from IP " + ip, 201);

  res.status(201).json({
    ok: true,
    token,
    user: { id: user.id, username: user.username, role: user.role },
    workspace: user.workspace
  });
});

app.post("/api/v1/auth/login", (req, res) => {
  const ip = getIp(req);
  if (isRateLimited(ip)) return res.status(429).json({ error: "Majaribio mengi sana. Subiri kidogo." });

  ensureAdminAccount();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const seedKey = String(req.body.seed_key || "").trim();

  const user = accountsByEmail.get(email);
  if (!user || !verifySecret(password, user.passwordHash)) {
    pushLog(req, null, "AUTH", "LOGIN_FAIL", "Failed login attempt", 401);
    return res.status(401).json({ error: "Taarifa za kuingia si sahihi." });
  }
  if (user.role === "ADMIN" && seedKey && !equalText(seedKey, ADMIN_SECRET)) {
    pushLog(req, user, "AUTH", "ADMIN_SEED_MISMATCH", "Seed mismatch", 403);
    return res.status(403).json({ error: "Seed key ya Admin si sahihi." });
  }

  const token = "KSL_" + crypto.randomBytes(18).toString("hex");
  sessionsByToken.set(token, user);
  res.cookie("ksl_session", token, { httpOnly: false, sameSite: "lax", maxAge: 86400000 });
  pushLog(req, user, "AUTH", "LOGIN", "Logged in (" + user.role + ")", 200);

  res.json({
    ok: true,
    token,
    user: { id: user.id, username: user.username, role: user.role },
    workspace: user.workspace
  });
});

app.get("/api/v1/lab/session", requireAuth, (req, res) => {
  res.json({
    ok: true,
    user: { id: req.user.id, username: req.user.username, role: req.user.role },
    workspace: req.user.workspace
  });
});

app.post("/api/v1/ctf/ledger", requireAuth, (req, res) => {
  const ws = req.user.workspace;
  const op = String(req.body.op || "").toUpperCase();
  const amount = Number(req.body.amount);

  if (!Number.isFinite(amount) || amount <= 0) {
    pushLog(req, req.user, "CRITICAL_LEDGER", op || "UNKNOWN", "Invalid amount", 400);
    return res.status(400).json({ error: "Kiasi lazima kiwe namba chanya." });
  }

  if (op === "HOLD") {
    if (ws.ledger.balance < amount) {
      pushLog(req, req.user, "CRITICAL_LEDGER", "HOLD_REJECTED", "Insufficient balance", 409);
      return res.status(409).json({ error: "Salio halitoshi kwa hatua hii." });
    }
    ws.ledger.balance -= amount;
    ws.ledger.reserved += amount;
    ws.ledger.state = "HELD";
    pushLog(req, req.user, "CRITICAL_LEDGER", "HOLD", "Amount=" + amount + ", Bal=" + ws.ledger.balance + ", Res=" + ws.ledger.reserved, 200);
    return res.json({ ok: true, ledger: ws.ledger });
  }

  if (op === "SETTLE") {
    if (ws.ledger.state !== "HELD" || ws.ledger.reserved < amount) {
      pushLog(req, req.user, "CRITICAL_LEDGER", "SETTLE_REJECTED", "Invalid state or reserve", 409);
      return res.status(409).json({ error: "Hali ya muamala hairuhusu SETTLE kwa kiasi hicho." });
    }
    ws.ledger.reserved -= amount;
    ws.ledger.settledCount += 1;
    ws.ledger.state = ws.ledger.reserved > 0 ? "HELD" : "SETTLED";
    pushLog(req, req.user, "CRITICAL_LEDGER", "SETTLE", "Settled=" + amount + ", State=" + ws.ledger.state, 200);
    return res.json({ ok: true, ledger: ws.ledger });
  }

  if (op === "CANCEL_HOLD") {
    if (ws.ledger.state !== "HELD" || ws.ledger.reserved <= 0) {
      pushLog(req, req.user, "CRITICAL_LEDGER", "CANCEL_REJECTED", "No active hold", 409);
      return res.status(409).json({ error: "Hakuna kiasi kilichohifadhiwa kurejeshwa." });
    }
    const releaseAmt = Math.min(amount, ws.ledger.reserved);
    ws.ledger.reserved -= releaseAmt;
    ws.ledger.balance += releaseAmt;
    ws.ledger.state = ws.ledger.reserved > 0 ? "HELD" : "IDLE";
    pushLog(req, req.user, "CRITICAL_LEDGER", "CANCEL_HOLD", "Released=" + releaseAmt + ", Bal=" + ws.ledger.balance, 200);
    return res.json({ ok: true, ledger: ws.ledger });
  }

  pushLog(req, req.user, "CRITICAL_LEDGER", "INVALID_OP", op, 400);
  res.status(400).json({ error: "Operesheni isiyotambulika." });
});

app.post("/api/v1/ctf/org", requireAuth, (req, res) => {
  const ws = req.user.workspace;
  const action = String(req.body.action || "READ").toUpperCase();
  const targetId = String(req.body.target_id || "").trim();
  const contextHeader = String(req.body.context_token || "").trim();

  if (action === "SWITCH_CONTEXT") {
    const allowed = ["MEMBER", "AUDITOR_READ"];
    if (!allowed.includes(targetId)) {
      pushLog(req, req.user, "HIGH_ORG", "CTX_DENIED", "Requested context=" + targetId, 403);
      return res.status(403).json({ error: "Muktadha huu hauruhusiwi." });
    }
    ws.org.activeContext = targetId;
    pushLog(req, req.user, "HIGH_ORG", "SWITCH_CONTEXT", "Context=" + targetId, 200);
    return res.json({ ok: true, activeContext: ws.org.activeContext });
  }

  if (action === "READ") {
    const rec = ws.org.records[targetId];
    if (!rec) {
      pushLog(req, req.user, "HIGH_ORG", "NOT_FOUND", targetId, 404);
      return res.status(404).json({ error: "Rekodi haipo." });
    }
    const authorized = rec.owner === req.user.id || (ws.org.activeContext === "AUDITOR_READ" && Boolean(contextHeader));
    if (!authorized) {
      pushLog(req, req.user, "HIGH_ORG", "ACCESS_DENIED", "Target=" + targetId + ", Ctx=" + ws.org.activeContext, 403);
      return res.status(403).json({ error: "Ufikiaji umekataliwa kwa muktadha wa sasa." });
    }
    pushLog(req, req.user, "HIGH_ORG", "READ_OK", "Target=" + targetId, 200);
    return res.json({ ok: true, record: rec });
  }

  pushLog(req, req.user, "HIGH_ORG", "INVALID_ACTION", action, 400);
  res.status(400).json({ error: "Action isiyotambulika." });
});

app.post("/api/v1/ctf/pipeline", requireAuth, (req, res) => {
  const ws = req.user.workspace;
  const action = String(req.body.action || "").toUpperCase();
  const tokenInput = String(req.body.step_token || "").trim();

  if (action === "ADVANCE") {
    if (ws.pipeline.stage === "DRAFT") {
      ws.pipeline.stage = "REVIEW";
      pushLog(req, req.user, "MEDIUM_PIPELINE", "ADVANCE_REVIEW", "Stage=REVIEW", 200);
      return res.json({ ok: true, stage: ws.pipeline.stage });
    }
    if (ws.pipeline.stage === "REVIEW") {
      ws.pipeline.stage = "APPROVED";
      pushLog(req, req.user, "MEDIUM_PIPELINE", "ADVANCE_APPROVED", "Stage=APPROVED", 200);
      return res.json({ ok: true, stage: ws.pipeline.stage });
    }
    pushLog(req, req.user, "MEDIUM_PIPELINE", "ADVANCE_BLOCKED", "Stage=" + ws.pipeline.stage, 409);
    return res.status(409).json({ error: "Hujaweza kusonga mbele kutoka hali ya sasa." });
  }

  if (action === "FINALIZE") {
    if (ws.pipeline.stage !== "APPROVED" || !equalText(tokenInput, ws.pipeline.stepToken)) {
      pushLog(req, req.user, "MEDIUM_PIPELINE", "FINALIZE_REJECTED", "Stage=" + ws.pipeline.stage, 409);
      return res.status(409).json({ error: "Masharti ya FINALIZE hayajakamilika." });
    }
    ws.pipeline.stage = "COMPLETED";
    ws.pipeline.completedRuns += 1;
    ws.pipeline.stepToken = crypto.randomBytes(4).toString("hex");
    pushLog(req, req.user, "MEDIUM_PIPELINE", "FINALIZE_OK", "Runs=" + ws.pipeline.completedRuns, 200);
    return res.json({ ok: true, pipeline: ws.pipeline });
  }

  pushLog(req, req.user, "MEDIUM_PIPELINE", "INVALID_ACTION", action, 400);
  res.status(400).json({ error: "Action isiyotambulika." });
});

app.post("/api/v1/lab/findings", requireAuth, (req, res) => {
  const severity = String(req.body.severity || "MEDIUM").toUpperCase();
  const platform = String(req.body.platform || "GENERAL").toUpperCase();
  const notes = String(req.body.notes || "").trim();
  if (!notes) return res.status(400).json({ error: "Weka maelezo ya uchunguzi." });

  const item = {
    id: "REP-" + crypto.randomBytes(3).toString("hex").toUpperCase(),
    ts: new Date().toISOString(),
    ip: getIp(req),
    userId: req.user.id,
    username: req.user.username,
    severity,
    platform,
    notes
  };
  findings.unshift(item);
  pushLog(req, req.user, platform, "SUBMIT_FINDING", item.id + " [" + severity + "]", 201);
  res.status(201).json({ ok: true, finding: item });
});

app.get("/api/v1/admin/dashboard", requireAuth, requireAdmin, (req, res) => {
  const filterIp = String(req.query.ip || "").trim();
  const students = Array.from(accountsByEmail.values())
    .filter(u => u.role === "STUDENT")
    .map(u => ({
      id: u.id,
      username: u.username,
      email: u.email,
      status: u.workspace.status,
      balance: u.workspace.ledger.balance,
      reserved: u.workspace.ledger.reserved,
      pipelineStage: u.workspace.pipeline.stage,
      createdAt: u.createdAt
    }));

  const logs = filterIp
    ? telemetryLogs.filter(l => l.ip.includes(filterIp))
    : telemetryLogs.slice(0, 250);

  res.json({ ok: true, students, logs, findings: findings.slice(0, 100) });
});

app.post("/api/v1/admin/command", requireAuth, requireAdmin, (req, res) => {
  const targetKey = String(req.body.target || "").trim();
  const cmd = String(req.body.command || "").toUpperCase().trim();
  const student = Array.from(accountsByEmail.values()).find(
    u => u.role === "STUDENT" && (u.id === targetKey || u.username === targetKey || u.email === targetKey)
  );
  if (!student) return res.status(404).json({ error: "Mwanafunzi hajapatikana." });

  if (cmd === "SUSPEND") student.workspace.status = "SUSPENDED";
  else if (cmd === "ACTIVATE") student.workspace.status = "ACTIVE";
  else if (cmd === "RESET") {
    student.workspace = makeWorkspace(student.id, student.username);
  } else {
    return res.status(400).json({ error: "Command isiyotambulika." });
  }

  pushLog(req, req.user, "ADMIN", "COMMAND_" + cmd, "Target=" + student.id, 200);
  res.json({ ok: true, studentId: student.id, status: student.workspace.status });
});

app.listen(PORT, () => console.log("KHALIDSEC LAB server running on port " + PORT));
