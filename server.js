const express = require("express");
const cors = require("cors");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const ADMIN_SECRET = process.env.ADMIN_SECRET || process.env.LAB_SEED_KEY || "WEKA_SEED_YAKO_HAPA";
const ALLOWED_ORIGIN = "https://findguard-api-production-5ecb6ccf.up.railway.app";

app.set("trust proxy", true);
app.use(cors({ origin: (origin, cb) => cb(null, true), credentials: true }));
app.use(express.json());

const students = new Map();
const ipLogs = [];
const findings = [];

function clientIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (typeof xf === "string" && xf.trim()) return xf.split(",")[0].trim();
  return (req.ip || "").replace(/^::ffff:/, "") || "unknown";
}

function recordLog(req, student, action, detail) {
  ipLogs.unshift({
    id: crypto.randomBytes(5).toString("hex"),
    ts: new Date().toISOString(),
    ip: clientIp(req),
    studentId: student ? student.id : "GUEST",
    username: student ? student.username : "guest",
    method: req.method,
    path: req.originalUrl,
    action,
    detail
  });
  if (ipLogs.length > 500) ipLogs.length = 500;
}

function readToken(req) {
  const auth = req.headers.authorization || "";
  if (auth.startsWith("Bearer ")) return auth.slice(7).trim();
  const ck = req.headers.cookie || "";
  const m = ck.match(/(?:^|;\s*)khalidsec_lab_token=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : "";
}

function authStudent(req, res, next) {
  const tok = readToken(req);
  const s = students.get(tok);
  if (!s) {
    recordLog(req, null, "AUTH_FAIL", "Token au cookie haipo");
    return res.status(401).json({ error: "Jisajili kwanza ili kupata token/cookie." });
  }
  if (s.status !== "ACTIVE") {
    recordLog(req, s, "STATUS_BLOCK", `Hali ni ${s.status}`);
    return res.status(403).json({ error: `Akaunti ipo ${s.status}.` });
  }
  req.student = s;
  next();
}

function authAdmin(req, res, next) {
  const key = req.headers["x-admin-key"] || req.headers["x-seed-key"] || req.query.admin_key || req.query.seed || "";
  if (key !== ADMIN_SECRET) {
    recordLog(req, null, "ADMIN_DENIED", "Jaribio la admin/seed lisilo sahihi");
    return res.status(403).json({ error: "Seed / Admin key si sahihi." });
  }
  next();
}

app.get("/health", (_, res) => res.json({ ok: true, lab: "KHALIDSEC_LOGIC_LAB", api: ALLOWED_ORIGIN }));

app.post("/api/v1/lab/register", (req, res) => {
  const username = String(req.body.username || "").trim();
  if (!username) return res.status(400).json({ error: "Weka username." });

  const id = "STU-" + crypto.randomBytes(3).toString("hex").toUpperCase();
  const token = "KSL_" + crypto.randomBytes(16).toString("hex");
  const student = {
    id,
    username,
    token,
    status: "ACTIVE",
    balance: 100,
    score: 0,
    createdAt: new Date().toISOString(),
    flow: { state: "OPEN", nonce: crypto.randomBytes(4).toString("hex") },
    vault: {
      [id]: { owner: id, note: `Rekodi yako (${username})` },
      "VAULT-LOCKED": { owner: "SYSTEM", note: "Inahitaji uthibitisho wa muktadha wa idhini." }
    },
    escrow: { stage: "IDLE", settled: false }
  };

  students.set(token, student);
  recordLog(req, student, "REGISTER", `Token/cookie imetolewa (${id})`);
  res.cookie("khalidsec_lab_token", token, { httpOnly: false, sameSite: "lax", maxAge: 43200000 });
  res.status(201).json({
    ok: true,
    studentId: id,
    username,
    token,
    balance: student.balance,
    score: student.score,
    flow: student.flow,
    escrow: student.escrow
  });
});

app.post("/api/v1/lab/workflow/step", authStudent, (req, res) => {
  const s = req.student;
  const action = String(req.body.action || "").toUpperCase();
  const nonce = String(req.body.nonce || "");
  recordLog(req, s, "WORKFLOW", `Action=${action}, State=${s.flow.state}`);

  if (action === "STAGE_1") {
    s.flow.state = "STAGED";
    return res.json({ ok: true, state: s.flow.state, nonceHint: "Kagua nonce ya session yako kabla ya COMMIT." });
  }
  if (action === "COMMIT") {
    if (s.flow.state !== "STAGED" || nonce !== s.flow.nonce) {
      return res.status(409).json({ ok: false, error: "Hatua au nonce haijalingana na mtiririko." });
    }
    s.flow.state = "COMMITTED";
    s.flow.nonce = crypto.randomBytes(4).toString("hex");
    s.score += 25;
    return res.json({ ok: true, state: s.flow.state, score: s.score, nextNonce: s.flow.nonce });
  }
  res.status(400).json({ error: "Tumia STAGE_1 au COMMIT." });
});

app.post("/api/v1/lab/records/inspect", authStudent, (req, res) => {
  const s = req.student;
  const recordId = String(req.body.record_id || "").trim();
  const contextProof = String(req.body.context_proof || "").trim();
  recordLog(req, s, "RECORD_ACCESS", `Target=${recordId}`);

  const item = s.vault[recordId];
  if (!item) return res.status(404).json({ error: "Rekodi haipo." });
  if (item.owner !== s.id && contextProof !== "VERIFIED_CONTEXT_TOKEN") {
    return res.status(403).json({ ok: false, error: "Ufikiaji umekataliwa: uthibitisho wa umiliki/muktadha unahitajika." });
  }
  if (item.owner !== s.id) s.score += 50;
  res.json({ ok: true, recordId, item, score: s.score });
});

app.post("/api/v1/lab/transfer/execute", authStudent, (req, res) => {
  const s = req.student;
  const amount = Number(req.body.amount);
  const phase = String(req.body.phase || "HOLD").toUpperCase();
  recordLog(req, s, "TRANSFER_FLOW", `Phase=${phase}, Amount=${amount}, Bal=${s.balance}`);

  if (!Number.isFinite(amount) || amount <= 0) return res.status(400).json({ error: "Weka kiasi > 0." });
  if (phase === "HOLD") {
    if (s.balance < amount) return res.status(400).json({ error: "Salio halitoshi." });
    s.balance -= amount;
    s.escrow.stage = "HELD";
    return res.json({ ok: true, stage: s.escrow.stage, balance: s.balance });
  }
  if (phase === "RELEASE") {
    if (s.escrow.stage !== "HELD" || s.escrow.settled) {
      return res.status(409).json({ ok: false, error: "Muamala haupo kwenye HELD au tayari umefungwa." });
    }
    s.escrow.stage = "RELEASED";
    s.escrow.settled = true;
    s.score += 75;
    return res.json({ ok: true, stage: s.escrow.stage, balance: s.balance, score: s.score });
  }
  res.status(400).json({ error: "Tumia HOLD au RELEASE." });
});

app.post("/api/v1/lab/findings", authStudent, (req, res) => {
  const s = req.student;
  const severity = String(req.body.severity || "MEDIUM").toUpperCase();
  const summary = String(req.body.summary || "").trim();
  if (!summary) return res.status(400).json({ error: "Andika maelezo ya finding." });
  const entry = {
    id: "FND-" + crypto.randomBytes(3).toString("hex").toUpperCase(),
    ts: new Date().toISOString(),
    ip: clientIp(req),
    studentId: s.id,
    username: s.username,
    severity,
    summary
  };
  findings.unshift(entry);
  recordLog(req, s, "FINDING_SUBMIT", `Severity=${severity}`);
  res.status(201).json({ ok: true, entry });
});

app.get("/api/v1/admin/overview", authAdmin, (_, res) => {
  res.json({
    ok: true,
    students: Array.from(students.values()).map(s => ({
      id: s.id,
      username: s.username,
      status: s.status,
      balance: s.balance,
      score: s.score,
      flowState: s.flow.state,
      escrowStage: s.escrow.stage
    })),
    ipLogs: ipLogs.slice(0, 200),
    findings: findings.slice(0, 100)
  });
});

app.post("/api/v1/admin/command", authAdmin, (req, res) => {
  const studentId = String(req.body.student_id || "").trim();
  const cmd = String(req.body.command || "").toUpperCase().trim();
  const target = Array.from(students.values()).find(x => x.id === studentId || x.username === studentId);
  if (!target) return res.status(404).json({ error: "Mwanafunzi hajapatikana." });

  if (cmd === "SUSPEND") target.status = "SUSPENDED";
  else if (cmd === "ACTIVATE") target.status = "ACTIVE";
  else if (cmd === "RESET") {
    target.balance = 100;
    target.flow.state = "OPEN";
    target.escrow.stage = "IDLE";
    target.escrow.settled = false;
  }
  recordLog(req, target, "ADMIN_CMD", `Command=${cmd} -> ${target.id}`);
  res.json({ ok: true, student: { id: target.id, status: target.status, balance: target.balance, score: target.score } });
});

app.listen(PORT, () => console.log(`KHALIDSEC LAB API listening on ${PORT}`));
