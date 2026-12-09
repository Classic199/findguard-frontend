const express = require("express");
const cors = require("cors");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

// Hiari: weka ALLOWED_LAB_IPS="196.249.x.x,102.x.x.x" kwenye Railway kama unataka kufunga kwa IP maalum.
// Ikiwa haijawekwa (tupu), IP zote za wanafunzi zinaruhusiwa.
const ALLOWED_LAB_IPS = String(process.env.ALLOWED_LAB_IPS || "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

function getClientIp(req) {
  const xf = req.headers["x-forwarded-for"];
  if (xf) {
    return String(xf).split(",")[0].trim();
  }
  return String(req.socket?.remoteAddress || "").replace(/^::ffff:/, "");
}

app.use((req, res, next) => {
  if (req.path === "/health") return next();
  if (ALLOWED_LAB_IPS.length > 0) {
    const ip = getClientIp(req);
    if (!ALLOWED_LAB_IPS.includes(ip)) {
      return res.status(403).json({
        error: "Ufikiaji umezuiwa kwa IP hii kwenye mazingira ya labu ya sasa."
      });
    }
  }
  next();
});

const usersByEmail = new Map();
const usersById = new Map();
const tokensMap = new Map();
const telemetryLogs = [];
const findingsList = [];

function hashPass(pass) {
  return crypto.createHash("sha256").update(String(pass)).digest("hex");
}

function makeToken() {
  return "KSL_" + crypto.randomBytes(16).toString("hex");
}

function makeWorkspace(userId, username) {
  const step1Token = "STP-" + crypto.randomBytes(4).toString("hex").toUpperCase();
  const puzzleSeed = crypto.randomBytes(3).toString("hex").toUpperCase();
  return {
    status: "ACTIVE",
    criticalPuzzle: {
      seed: puzzleSeed,
      step: 1,
      discoveredClues: [],
      solved: false
    },
    org: {
      orgId: "ORG-" + crypto.randomBytes(2).toString("hex").toUpperCase(),
      activeContext: "MEMBER",
      records: {
        [userId]: {
          id: userId,
          owner: userId,
          scope: "MEMBER",
          title: "Faili la Mwanafunzi (" + username + ")",
          note: "Hali ya kawaida ya mwanachama."
        },
        "CTX-VAULT-01": {
          id: "CTX-VAULT-01",
          owner: "SYSTEM_CORE",
          scope: "ELEVATED",
          title: "Kumbukumbu ya Muktadha wa Ndani",
          note: "Inahitaji muktadha sahihi wa uchunguzi (mfano: AUDITOR_VIEW) na uhakiki wa tokeni."
        }
      }
    },
    pipeline: {
      stage: "DRAFT",
      stepToken: step1Token,
      completedRuns: 0
    }
  };
}

function pushLog(user, platform, action, detail, statusCode, req) {
  telemetryLogs.unshift({
    id: "LOG-" + crypto.randomBytes(3).toString("hex").toUpperCase(),
    ts: new Date().toISOString(),
    ip: req ? getClientIp(req) : "0.0.0.0",
    userId: user ? user.id : "GUEST",
    username: user ? user.username : "guest",
    role: user ? user.role : "GUEST",
    platform: platform || "LAB",
    action: action || "EVENT",
    detail: detail || "",
    statusCode: statusCode || 200
  });
  if (telemetryLogs.length > 1000) {
    telemetryLogs.length = 1000;
  }
}

// Tengeneza akaunti ya mfano ya mwanafunzi na admin ikihitajika
function seedDefaultAccounts() {
  const adminEmail = "admin@khalidsec.lab";
  if (!usersByEmail.has(adminEmail)) {
    const admin = {
      id: "ADM-001",
      username: "khalid_admin",
      email: adminEmail,
      passHash: hashPass("AdminKhalid#2026"),
      role: "ADMIN",
      createdAt: new Date().toISOString(),
      workspace: makeWorkspace("ADM-001", "khalid_admin")
    };
    usersByEmail.set(adminEmail, admin);
    usersById.set(admin.id, admin);
  }
}
seedDefaultAccounts();

function requireAuth(req, res, next) {
  const authHeader = String(req.headers.authorization || "");
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  if (!token || !tokensMap.has(token)) {
    return res.status(401).json({ error: "Tafadhali ingia kwanza ili kupata tokeni ya labu." });
  }
  const userId = tokensMap.get(token);
  const user = usersById.get(userId);
  if (!user) {
    return res.status(401).json({ error: "Akaunti ya tokeni hii haijapatikana." });
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== "ADMIN") {
    return res.status(403).json({ error: "Sehemu hii ni ya Admin pekee." });
  }
  next();
}

app.get("/health", (req, res) => {
  res.json({ ok: true, service: "KHALIDSEC-LAB-API", status: "UP" });
});

app.post("/api/v1/auth/signup", (req, res) => {
  const username = String(req.body.username || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!username || !email || !password) {
    return res.status(400).json({ error: "Jaza username, email, na nenosiri." });
  }
  if (usersByEmail.has(email)) {
    pushLog(null, "AUTH", "SIGNUP_DUPLICATE", "Email=" + email, 409, req);
    return res.status(409).json({ error: "Email hii tayari imesajiliwa." });
  }

  const userId = "STU-" + crypto.randomBytes(3).toString("hex").toUpperCase();
  const user = {
    id: userId,
    username,
    email,
    passHash: hashPass(password),
    role: "STUDENT",
    createdAt: new Date().toISOString(),
    workspace: makeWorkspace(userId, username)
  };

  usersByEmail.set(email, user);
  usersById.set(userId, user);

  const token = makeToken();
  tokensMap.set(token, userId);

  pushLog(user, "AUTH", "SIGNUP_OK", "New student registered", 201, req);
  return res.status(201).json({
    ok: true,
    token,
    user: { id: user.id, username: user.username, role: user.role },
    workspace: user.workspace
  });
});

app.post("/api/v1/auth/login", (req, res) => {
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");
  const user = usersByEmail.get(email);

  if (!user || user.passHash !== hashPass(password)) {
    pushLog(user || null, "AUTH", "LOGIN_FAIL", "Email=" + email, 401, req);
    return res.status(401).json({ error: "Email au nenosiri si sahihi." });
  }

  const token = makeToken();
  tokensMap.set(token, user.id);

  pushLog(user, "AUTH", "LOGIN_OK", "Logged in", 200, req);
  return res.json({
    ok: true,
    token,
    user: { id: user.id, username: user.username, role: user.role },
    workspace: user.workspace
  });
});

app.get("/api/v1/lab/session", requireAuth, (req, res) => {
  const u = req.user;
  pushLog(u, "LAB", "SESSION_CHECK", "Checked lab session", 200, req);
  return res.json({
    ok: true,
    user: { id: u.id, username: u.username, role: u.role },
    workspace: u.workspace
  });
});

// Sehemu ya zamani ya ledger imefungwa kabisa
app.all("/api/v1/ctf/ledger", requireAuth, (req, res) => {
  pushLog(req.user, "LAB_1_CRITICAL", "LEDGER_CLOSED", "Attempted closed ledger endpoint", 410, req);
  return res.status(410).json({
    error: "Sehemu ya zamani ya ledger imeondolewa kwenye maabara hii. Tumia /api/v1/ctf/critical."
  });
});

// LABU 1 (CRITICAL): Changamoto ya logic na uchunguzi wa kufikirisha (hatua 3 za uchambuzi)
app.post("/api/v1/ctf/critical", requireAuth, (req, res) => {
  const pz = req.user.workspace.criticalPuzzle;
  const query = String(req.body.query || req.body.context || "").trim();
  const clueCode = String(req.body.clue || req.body.code || req.headers["x-lab-clue"] || "").trim().toUpperCase();

  if (!query && !clueCode) {
    pushLog(req.user, "LAB_1_CRITICAL", "EMPTY_PROBE", "No query provided", 400, req);
    return res.status(400).json({
      error: "Andika hoja ya kuchunguza (mfano: chunguza muundo au chunguza muktadha)."
    });
  }

  const qLower = query.toLowerCase();

  // Hatua ya 1: Kuchunguza muundo wa mwanzo na kupata kidokezo cha kwanza
  if (pz.step === 1) {
    if (qLower.includes("muundo") || qLower.includes("mfumo") || qLower.includes("ramani") || qLower.includes("architecture")) {
      const clue1 = "DALILI-1-" + pz.seed.slice(0, 2);
      pz.step = 2;
      if (!pz.discoveredClues.includes(clue1)) pz.discoveredClues.push(clue1);
      pushLog(req.user, "LAB_1_CRITICAL", "STEP_1_PASS", "Discovered " + clue1, 200, req);
      return res.json({
        ok: true,
        lab: "LAB_1_CRITICAL",
        hatua: "1/3 imekamilika",
        muonekano: "Mfumo una tabaka za ndani (muktadha, idhini, na mtiririko). Angalia uhusiano kati ya muktadha wako wa sasa na kumbukumbu za ndani.",
        kidokezoChaUchunguzi: clue1,
        swaliLaKufikiria: "Kwa nini muktadha wa kawaida peke yake hautoshi kuona taarifa za ndani, na ni dalili gani inapaswa kuunganishwa kwenye hatua ya pili?"
      });
    }
    pushLog(req.user, "LAB_1_CRITICAL", "STEP_1_HINT", "Query=" + query, 200, req);
    return res.json({
      ok: true,
      lab: "LAB_1_CRITICAL",
      hatua: "1/3",
      ujumbe: "Umeanza uchunguzi. Jaribu kuchunguza 'muundo' wa mfumo kwanza ili upate dalili ya kwanza."
    });
  }

  // Hatua ya 2: Kuunganisha dalili ya 1 na kuchunguza muktadha/idhini
  if (pz.step === 2) {
    const expectedClue1 = "DALILI-1-" + pz.seed.slice(0, 2);
    const hasClue1 = clueCode === expectedClue1 || query.toUpperCase().includes(expectedClue1);
    const checksContext = qLower.includes("muktadha") || qLower.includes("idhini") || qLower.includes("context") || qLower.includes("scope");

    if (hasClue1 && checksContext) {
      const clue2 = "DALILI-2-" + pz.seed.slice(2, 4);
      pz.step = 3;
      if (!pz.discoveredClues.includes(clue2)) pz.discoveredClues.push(clue2);
      pushLog(req.user, "LAB_1_CRITICAL", "STEP_2_PASS", "Discovered " + clue2, 200, req);
      return res.json({
        ok: true,
        lab: "LAB_1_CRITICAL",
        hatua: "2/3 imekamilika",
        muonekano: "Umebaini kuwa mfumo hukagua muktadha kabla ya kufungua sehemu ya ndani. Hata hivyo, kuna sheria ya logic inayoamua kama kumbukumbu ya ndani inaweza kufikiwa.",
        kidokezoChaUchunguzi: clue2,
        swaliLaKufikiria: "Ukiunganisha dalili zote mbili pamoja na uchunguzi wa 'logic' ya ufikiaji, unawezaje kuthibitisha udhaifu wa CRITICAL?"
      });
    }

    pushLog(req.user, "LAB_1_CRITICAL", "STEP_2_RETRY", "Query=" + query, 200, req);
    return res.json({
      ok: true,
      lab: "LAB_1_CRITICAL",
      hatua: "2/3",
      ujumbe: "Unakaribia. Unganisha dalili ya hatua ya 1 (" + expectedClue1 + ") na uchunguzi wa 'muktadha' au 'idhini'."
    });
  }

  // Hatua ya 3: Uthibitisho wa mwisho wa logic ya CRITICAL
  const expectedClue2 = "DALILI-2-" + pz.seed.slice(2, 4);
  const hasClue2 = clueCode === expectedClue2 || query.toUpperCase().includes(expectedClue2);
  const checksLogic = qLower.includes("logic") || qLower.includes("udhaifu") || qLower.includes("siri") || qLower.includes("hitimisho");

  if (hasClue2 && checksLogic) {
    pz.solved = true;
    pushLog(req.user, "LAB_1_CRITICAL", "CRITICAL_LOGIC_VERIFIED", "Puzzle solved", 200, req);
    return res.json({
      ok: true,
      lab: "LAB_1_CRITICAL",
      hatua: "3/3 — UMEKAMILISHA UCHUNGUZI",
      hitimishoLaMfumo: {
        kampuni: "KHALIDSEC-CORP-INTERNAL",
        muundoWaNdani: ["Kitengo cha Utambulisho", "Kagua Muktadha & Idhini", "Kumbukumbu za Siri za Mfumo", "Kumbukumbu ya Matukio"],
        udhaifuUliobainika: "Udhaifu wa logic ya uthibitishaji wa muktadha/idhini unaoweza kuruhusu ufikiaji usio na mpaka sahihi wa taarifa za ndani."
      },
      maelekezo: "Sasa nenda kwenye fomu ya 'Wasilisha Ripoti ya Udhaifu (Finding)' na uandike kwa ufupi logic uliyoigundua."
    });
  }

  pushLog(req.user, "LAB_1_CRITICAL", "STEP_3_RETRY", "Query=" + query, 200, req);
  return res.json({
    ok: true,
    lab: "LAB_1_CRITICAL",
    hatua: "3/3",
    ujumbe: "Hatua ya mwisho: tumia dalili ya " + expectedClue2 + " na ufanye uchunguzi wa 'logic' au 'udhaifu' ili kufichua muundo wa ndani."
  });
});

// LABU 2 (HIGH): Idhini na Muktadha
app.post("/api/v1/ctf/org", requireAuth, (req, res) => {
  const ws = req.user.workspace;
  const action = String(req.body.action || "READ").toUpperCase();
  const targetId = String(req.body.target_id || req.body.query || req.user.id).trim();

  if (action === "SWITCH_CONTEXT") {
    const allowed = ["MEMBER", "AUDITOR_VIEW"];
    if (!allowed.includes(targetId)) {
      pushLog(req.user, "LAB_2_HIGH", "BAD_CONTEXT", "Target=" + targetId, 400, req);
      return res.status(400).json({ error: "Muktadha huo hautambuliki." });
    }
    ws.org.activeContext = targetId;
    pushLog(req.user, "LAB_2_HIGH", "CONTEXT_CHANGED", "Context=" + targetId, 200, req);
    return res.json({ ok: true, activeContext: ws.org.activeContext });
  }

  const record = ws.org.records[targetId];
  if (!record) {
    pushLog(req.user, "LAB_2_HIGH", "NOT_FOUND", "Target=" + targetId, 404, req);
    return res.status(404).json({ error: "Kumbukumbu haikupatikana." });
  }

  if (record.scope === "ELEVATED" && ws.org.activeContext !== "AUDITOR_VIEW") {
    pushLog(req.user, "LAB_2_HIGH", "ACCESS_DENIED", "Target=" + targetId + " while " + ws.org.activeContext, 403, req);
    return res.status(403).json({
      error: "Kumbukumbu hii imelindwa kwa muktadha wa juu (ELEVATED). Muktadha wako wa sasa ni " + ws.org.activeContext + "."
    });
  }

  pushLog(req.user, "LAB_2_HIGH", "READ_OK", "Target=" + targetId, 200, req);
  return res.json({ ok: true, record });
});

// LABU 3 (MEDIUM): Mtiririko wa Hatua (Workflow)
app.post("/api/v1/ctf/pipeline", requireAuth, (req, res) => {
  const pipe = req.user.workspace.pipeline;
  const action = String(req.body.action || "ADVANCE").toUpperCase();
  const stepToken = String(req.body.stepToken || "").trim();

  if (action === "ADVANCE") {
    pipe.stage = pipe.stage === "DRAFT" ? "REVIEW" : "READY_FINAL";
    pipe.stepToken = "STP-" + crypto.randomBytes(4).toString("hex").toUpperCase();
    pushLog(req.user, "LAB_3_MEDIUM", "STAGE_ADVANCE", "Stage=" + pipe.stage, 200, req);
    return res.json({ ok: true, pipeline: pipe });
  }

  if (action === "FINALIZE") {
    if (!stepToken || stepToken !== pipe.stepToken) {
      pushLog(req.user, "LAB_3_MEDIUM", "BAD_STEP_TOKEN", "Provided=" + stepToken, 400, req);
      return res.status(400).json({ error: "Step token si sahihi au haijawekwa." });
    }
    pipe.stage = "COMPLETED";
    pipe.completedRuns += 1;
    pipe.stepToken = "STP-" + crypto.randomBytes(4).toString("hex").toUpperCase();
    pushLog(req.user, "LAB_3_MEDIUM", "FINALIZED", "Runs=" + pipe.completedRuns, 200, req);
    return res.json({ ok: true, pipeline: pipe });
  }

  pushLog(req.user, "LAB_3_MEDIUM", "INVALID_ACTION", "Action=" + action, 400, req);
  return res.status(400).json({ error: "Chagua ADVANCE au FINALIZE." });
});

app.post("/api/v1/lab/findings", requireAuth, (req, res) => {
  const platform = String(req.body.platform || "LAB_1_CRITICAL").trim();
  const severity = String(req.body.severity || "CRITICAL").trim();
  const notes = String(req.body.notes || "").trim();

  if (!notes) {
    return res.status(400).json({ error: "Andika maelezo ya udhaifu uliouona." });
  }

  const item = {
    id: "REP-" + crypto.randomBytes(3).toString("hex").toUpperCase(),
    ts: new Date().toISOString(),
    ip: getClientIp(req),
    userId: req.user.id,
    username: req.user.username,
    platform,
    severity,
    notes
  };

  findingsList.unshift(item);
  pushLog(req.user, platform, "SUBMIT_FINDING", item.id + " [" + severity + "]", 201, req);
  return res.status(201).json({ ok: true, finding: item });
});

app.get("/api/v1/admin/dashboard", requireAuth, requireAdmin, (req, res) => {
  const filterIp = String(req.query.ip || "").trim();
  const students = Array.from(usersByEmail.values())
    .filter((u) => u.role === "STUDENT")
    .map((u) => ({
      id: u.id,
      username: u.username,
      email: u.email,
      status: u.workspace.status,
      criticalStep: u.workspace.criticalPuzzle?.step || 1,
      criticalSolved: Boolean(u.workspace.criticalPuzzle?.solved),
      pipelineStage: u.workspace.pipeline?.stage || "DRAFT",
      createdAt: u.createdAt
    }));

  const logs = filterIp
    ? telemetryLogs.filter((l) => l.ip.includes(filterIp))
    : telemetryLogs.slice(0, 250);

  return res.json({
    ok: true,
    students,
    logs,
    findings: findingsList.slice(0, 100)
  });
});

app.listen(PORT, () => {
  console.log("KHALIDSEC LAB API iko hewani kwenye port " + PORT);
});
