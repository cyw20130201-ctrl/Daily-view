const express = require("express");
const mongoose = require("mongoose");
const cors = require("cors");
const crypto = require("crypto");

const app = express();

const PORT = process.env.PORT || 4000;
const MONGODB_URI = process.env.MONGODB_URI || "mongodb://mongo:27017/daily_view";
const ADMIN_PASSCODE = process.env.ADMIN_PASSCODE || "change-this-admin-password";
const CORS_ORIGIN = process.env.CORS_ORIGIN || "*";

app.use(cors({ origin: CORS_ORIGIN }));
app.use(express.json({ limit: "15mb" }));

// 메모리 기반 관리자 세션 토큰 저장소 (운영 시 Redis나 DB 세션으로 확장 가능)
const activeAdminTokens = new Set();

/* =========================================================================
   1. MongoDB 스키마 정의
   ========================================================================= */
const shotSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true, index: true },
    authorId: { type: String, required: true, index: true },
    image: { type: String, required: true },
    topic: { type: String, required: true, trim: true },
    memo: { type: String, required: true, trim: true },
    createdAt: { type: String, required: true },
    updatedAt: { type: String, default: "" },
    favorite: { type: Boolean, default: false }
  },
  { timestamps: true }
);

const dailyNoteSchema = new mongoose.Schema(
  {
    date: { type: String, required: true, unique: true, index: true },
    message: { type: String, required: true, trim: true }
  },
  { timestamps: true }
);

const Shot = mongoose.model("Shot", shotSchema);
const DailyNote = mongoose.model("DailyNote", dailyNoteSchema);

/* =========================================================================
   2. 헬퍼 및 인증 미들웨어
   ========================================================================= */
function getAuthorId(req) {
  const raw = req.header("X-Author-Id");
  return typeof raw === "string" ? raw.trim() : "";
}

function getBearerToken(req) {
  const auth = req.header("Authorization") || "";
  if (!auth.startsWith("Bearer ")) return "";
  return auth.slice(7).trim();
}

function isAdminRequest(req) {
  const token = getBearerToken(req);
  return Boolean(token && activeAdminTokens.has(token));
}

function requireAdmin(req, res, next) {
  if (!isAdminRequest(req)) {
    return res.status(401).json({ error: "관리자 인증이 필요합니다." });
  }
  return next();
}

function getTodayKey() {
  const now = new Date();
  const y = now.getFullYear();
  const m = String(now.getMonth() + 1).padStart(2, "0");
  const d = String(now.getDate()).padStart(2, "0");
  return `${y}-${m}-${d}`;
}

/* =========================================================================
   3. 관리자 인증 API
   ========================================================================= */
app.post("/api/admin/login", (req, res) => {
  const { passcode } = req.body || {};
  if (typeof passcode !== "string" || !passcode) {
    return res.status(400).json({ error: "비밀번호를 입력해 주세요." });
  }

  // 타이밍 공격 완화를 위한 고정 길이 비교
  const expectedBuf = Buffer.from(ADMIN_PASSCODE, "utf8");
  const actualBuf = Buffer.from(passcode, "utf8");
  const isSameLength = expectedBuf.length === actualBuf.length;
  const matched =
    isSameLength && crypto.timingSafeEqual(expectedBuf, actualBuf);

  if (!matched) {
    return res.status(401).json({ error: "비밀번호가 올바르지 않습니다." });
  }

  const token = crypto.randomBytes(32).toString("hex");
  activeAdminTokens.add(token);
  return res.json({ token });
});

app.get("/api/admin/session", (req, res) => {
  if (!isAdminRequest(req)) {
    return res.status(401).json({ authenticated: false });
  }
  return res.json({ authenticated: true });
});

app.post("/api/admin/logout", (req, res) => {
  const token = getBearerToken(req);
  if (token) {
    activeAdminTokens.delete(token);
  }
  return res.json({ ok: true });
});

/* =========================================================================
   4. 오늘의 한마디 API
   ========================================================================= */
app.get("/api/daily-note", async (req, res) => {
  try {
    const todayKey = getTodayKey();
    const doc = await DailyNote.findOne({ date: todayKey }).lean();
    if (!doc) {
      return res.json({ date: todayKey, message: "" });
    }
    return res.json({ date: doc.date, message: doc.message });
  } catch (err) {
    console.error("GET /api/daily-note error:", err);
    return res.status(500).json({ error: "오늘의 한마디를 불러오지 못했습니다." });
  }
});

app.put("/api/daily-note", requireAdmin, async (req, res) => {
  try {
    const { date, message } = req.body || {};
    const targetDate = typeof date === "string" && date.trim() ? date.trim() : getTodayKey();
    const trimmedMessage = typeof message === "string" ? message.trim() : "";

    if (!trimmedMessage) {
      return res.status(400).json({ error: "한마디 내용을 입력해 주세요." });
    }

    const updated = await DailyNote.findOneAndUpdate(
      { date: targetDate },
      { date: targetDate, message: trimmedMessage },
      { upsert: true, new: true, setDefaultsOnInsert: true }
    ).lean();

    return res.json({ date: updated.date, message: updated.message });
  } catch (err) {
    console.error("PUT /api/daily-note error:", err);
    return res.status(500).json({ error: "오늘의 한마디 저장에 실패했습니다." });
  }
});

/* =========================================================================
   5. 한 컷(Shots) CRUD API
   ========================================================================= */
app.get("/api/shots", async (req, res) => {
  try {
    const list = await Shot.find({}).sort({ createdAtDb: -1, _id: -1 }).lean();
    return res.json(
      list.map((item) => ({
        id: item.id,
        authorId: item.authorId,
        image: item.image,
        topic: item.topic,
        memo: item.memo,
        createdAt: item.createdAt,
        updatedAt: item.updatedAt || "",
        favorite: Boolean(item.favorite)
      }))
    );
  } catch (err) {
    console.error("GET /api/shots error:", err);
    return res.status(500).json({ error: "목록을 불러오지 못했습니다." });
  }
});

app.post("/api/shots", async (req, res) => {
  try {
    const authorId = getAuthorId(req) || (req.body && req.body.authorId) || "";
    const { id, image, topic, memo, createdAt, favorite } = req.body || {};

    if (!authorId || !image || !topic || !memo) {
      return res.status(400).json({ error: "필수 항목이 누락되었습니다." });
    }

    const doc = await Shot.create({
      id: typeof id === "string" && id.trim() ? id.trim() : crypto.randomUUID(),
      authorId: String(authorId).trim(),
      image: String(image),
      topic: String(topic).trim(),
      memo: String(memo).trim(),
      createdAt: typeof createdAt === "string" && createdAt.trim() ? createdAt.trim() : "방금 전",
      favorite: Boolean(favorite)
    });

    return res.status(201).json({
      id: doc.id,
      authorId: doc.authorId,
      image: doc.image,
      topic: doc.topic,
      memo: doc.memo,
      createdAt: doc.createdAt,
      updatedAt: doc.updatedAt || "",
      favorite: Boolean(doc.favorite)
    });
  } catch (err) {
    console.error("POST /api/shots error:", err);
    return res.status(500).json({ error: "한 컷 등록에 실패했습니다." });
  }
});

app.patch("/api/shots/:id", async (req, res) => {
  try {
    const shotId = req.params.id;
    const authorId = getAuthorId(req);
    const shot = await Shot.findOne({ id: shotId });

    if (!shot) {
      return res.status(404).json({ error: "게시물을 찾을 수 없습니다." });
    }

    if (!authorId || shot.authorId !== authorId) {
      return res.status(403).json({ error: "수정 권한이 없습니다." });
    }

    const { topic, memo } = req.body || {};
    if (typeof topic === "string" && topic.trim()) {
      shot.topic = topic.trim();
    }
    if (typeof memo === "string" && memo.trim()) {
      shot.memo = memo.trim();
    }
    shot.updatedAt = new Date().toLocaleString("ko-KR", {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit"
    });

    await shot.save();
    return res.json({
      id: shot.id,
      authorId: shot.authorId,
      image: shot.image,
      topic: shot.topic,
      memo: shot.memo,
      createdAt: shot.createdAt,
      updatedAt: shot.updatedAt,
      favorite: Boolean(shot.favorite)
    });
  } catch (err) {
    console.error("PATCH /api/shots/:id error:", err);
    return res.status(500).json({ error: "수정에 실패했습니다." });
  }
});

app.patch("/api/shots/:id/favorite", async (req, res) => {
  try {
    const shotId = req.params.id;
    const shot = await Shot.findOne({ id: shotId });

    if (!shot) {
      return res.status(404).json({ error: "게시물을 찾을 수 없습니다." });
    }

    const nextFavorite =
      typeof req.body?.favorite === "boolean" ? req.body.favorite : !Boolean(shot.favorite);
    shot.favorite = nextFavorite;
    await shot.save();

    return res.json({ id: shot.id, favorite: Boolean(shot.favorite) });
  } catch (err) {
    console.error("PATCH /api/shots/:id/favorite error:", err);
    return res.status(500).json({ error: "즐겨찾기 변경에 실패했습니다." });
  }
});

app.delete("/api/shots/:id", async (req, res) => {
  try {
    const shotId = req.params.id;
    const authorId = getAuthorId(req);
    const admin = isAdminRequest(req);
    const shot = await Shot.findOne({ id: shotId });

    if (!shot) {
      return res.status(404).json({ error: "게시물을 찾을 수 없습니다." });
    }

    const isOwner = Boolean(authorId && shot.authorId === authorId);
    if (!isOwner && !admin) {
      return res.status(403).json({ error: "삭제 권한이 없습니다." });
    }

    await Shot.deleteOne({ id: shotId });
    return res.json({ ok: true, id: shotId });
  } catch (err) {
    console.error("DELETE /api/shots/:id error:", err);
    return res.status(500).json({ error: "삭제에 실패했습니다." });
  }
});

/* =========================================================================
   6. 서버 시작
   ========================================================================= */
mongoose
  .connect(MONGODB_URI)
  .then(() => {
    console.log("MongoDB 연결 성공:", MONGODB_URI);
    app.listen(PORT, () => {
      console.log(`Daily-view 백엔드 서버 실행 중: http://localhost:${PORT}`);
    });
  })
  .catch((err) => {
    console.error("MongoDB 연결 실패:", err);
    process.exit(1);
  });
