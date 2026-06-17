/**
 * FeedbackNet — API REST
 * POST /v1/feedback
 *
 * Stack: Node.js + Express + pg (PostgreSQL)
 * Deploy: Railway, Render, Fly.io ou qualquer VPS
 */

import express from "express";
import cors    from "cors";
import pg      from "pg";
import crypto  from "crypto";

const { Pool } = pg;
const app = express();

// ─── CONFIGURAÇÃO ─────────────────────────────────────────────────────────────
const PORT    = process.env.PORT    || 3000;
const DB_URL  = process.env.DATABASE_URL;  // ex: postgres://user:pass@host:5432/feedbacknet
const ORIGINS = (process.env.ALLOWED_ORIGINS || "*").split(",");

if (!DB_URL) {
  console.error("[startup] DATABASE_URL em falta. Define a variável de ambiente.");
  process.exit(1);
}

const pool = new Pool({ connectionString: DB_URL, ssl: { rejectUnauthorized: false } });

// ─── MIDDLEWARE ───────────────────────────────────────────────────────────────
app.use(express.json({ limit: "32kb" }));
app.use(cors({
  origin: ORIGINS.includes("*") ? "*" : function (origin, cb) {
    cb(null, ORIGINS.includes(origin) || !origin);
  },
  methods: ["POST", "GET", "OPTIONS"],
  allowedHeaders: ["Content-Type"],
}));

// ─── RATE LIMIT SIMPLES (em memória, substituir por Redis em produção) ─────────
const rateMap = new Map();
function rateLimit(ip, max = 30, windowMs = 60_000) {
  const now   = Date.now();
  const entry = rateMap.get(ip) || { count: 0, reset: now + windowMs };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + windowMs; }
  entry.count++;
  rateMap.set(ip, entry);
  return entry.count > max;
}
// Limpeza periódica do mapa
setInterval(() => {
  const now = Date.now();
  for (const [k, v] of rateMap) { if (now > v.reset) rateMap.delete(k); }
}, 60_000);

// ─── VALIDAÇÃO ────────────────────────────────────────────────────────────────
function validate(body) {
  const errors = [];
  if (!body.token  || typeof body.token  !== "string") errors.push("token em falta");
  if (!body.rating || typeof body.rating !== "number" || body.rating < 1 || body.rating > 5)
    errors.push("rating deve ser um número entre 1 e 5");
  if (body.comment && typeof body.comment !== "string")
    errors.push("comment deve ser string");
  if (body.page    && typeof body.page    !== "string")
    errors.push("page deve ser string");
  return errors;
}

// ─── ROTAS ────────────────────────────────────────────────────────────────────

/**
 * POST /v1/feedback
 * Body: { token, rating, comment?, page?, ua? }
 */
app.post("/v1/feedback", async (req, res) => {
  const ip = req.headers["x-forwarded-for"]?.split(",")[0].trim() || req.socket.remoteAddress;

  // rate limit
  if (rateLimit(ip)) {
    return res.status(429).json({ error: "Demasiados pedidos. Tenta mais tarde." });
  }

  // validação
  const errors = validate(req.body);
  if (errors.length) {
    return res.status(400).json({ error: errors.join("; ") });
  }

  const { token, rating, comment = "", page = "/", ua = "" } = req.body;

  const client = await pool.connect();
  try {
    // Verifica se o token existe e está ativo
    const projRes = await client.query(
      "SELECT id, name, is_active FROM projects WHERE token = $1 LIMIT 1",
      [token]
    );

    if (projRes.rowCount === 0) {
      return res.status(401).json({ error: "Token inválido." });
    }

    const project = projRes.rows[0];
    if (!project.is_active) {
      return res.status(403).json({ error: "Projeto inativo." });
    }

    // Insere o feedback
    const fbRes = await client.query(
      `INSERT INTO feedbacks (id, project_id, rating, comment, page, ua, ip_hash)
       VALUES ($1, $2, $3, $4, $5, $6, $7)
       RETURNING id, created_at`,
      [
        crypto.randomUUID(),
        project.id,
        rating,
        comment.trim().substring(0, 1000),
        page.substring(0, 500),
        ua.substring(0, 200),
        crypto.createHash("sha256").update(ip).digest("hex"), // nunca guardar IP em claro
      ]
    );

    // Atualiza estatísticas do projeto (avg + total)
    await client.query(
      `UPDATE projects
       SET total_feedbacks = total_feedbacks + 1,
           avg_rating = (
             SELECT ROUND(AVG(rating)::numeric, 2)
             FROM feedbacks
             WHERE project_id = $1
           ),
           updated_at = NOW()
       WHERE id = $1`,
      [project.id]
    );

    return res.status(201).json({
      id:         fbRes.rows[0].id,
      created_at: fbRes.rows[0].created_at,
    });

  } catch (err) {
    console.error("[POST /v1/feedback]", err.message);
    return res.status(500).json({ error: "Erro interno. Tenta mais tarde." });
  } finally {
    client.release();
  }
});

/**
 * GET /v1/health
 * Usado por Railway/Render para health checks
 */
app.get("/v1/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ status: "ok", ts: new Date().toISOString() });
  } catch {
    res.status(500).json({ status: "db_error" });
  }
});

// ─── ARRANQUE ────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`[FeedbackNet API] A correr na porta ${PORT}`);
});

export default app;
