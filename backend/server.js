require("dotenv").config();

const express = require("express");
const session = require("express-session");
const crypto = require("crypto");
const Database = require("better-sqlite3");
const { OAuth2Client } = require("google-auth-library");

const app = express();
const PORT = process.env.PORT || 5000;

// สร้างฐานข้อมูล SQLite
const db = new Database("users.db");

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    google_sub TEXT UNIQUE NOT NULL,
    name TEXT,
    email TEXT NOT NULL,
    picture TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )
`);

console.log("SQLite Connected");

// ตั้งค่า Session
app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: false,
    sameSite: "lax",
    maxAge: 86400000
  }
}));

// Google OAuth
const googleClient = new OAuth2Client(
  process.env.GOOGLE_CLIENT_ID,
  process.env.GOOGLE_CLIENT_SECRET,
  process.env.GOOGLE_REDIRECT_URI
);

// หน้าแรก
app.get("/", (req, res) => {
  if (req.session.user) {
    return res.send(`
      <h1>Login Successful</h1>
      <h2 id="name"></h2>
      <p id="email"></p>

      <form action="/auth/logout" method="POST">
        <button type="submit">Logout</button>
      </form>

      <script>
        fetch("/auth/me")
          .then(res => res.json())
          .then(user => {
            document.getElementById("name").textContent =
              "Welcome " + user.name;

            document.getElementById("email").textContent =
              user.email;
          });
      </script>
    `);
  }

  res.send(`
    <h1>Google Login - Mini Lab 3</h1>
    <p>Server is running!</p>
    <a href="/auth/google">
      <button>Login with Google</button>
    </a>
  `);
});

// เริ่ม Login
app.get("/auth/google", async (req, res) => {
  try {
    const state = crypto.randomBytes(32).toString("hex");

    const { codeVerifier, codeChallenge } =
      await googleClient.generateCodeVerifierAsync();

    req.session.oauth = {
      state,
      codeVerifier,
      createdAt: Date.now()
    };

    const url = googleClient.generateAuthUrl({
      scope: ["openid", "email", "profile"],
      state,
      code_challenge: codeChallenge,
      code_challenge_method: "S256",
      prompt: "select_account"
    });

    req.session.save(err => {
      if (err) return res.sendStatus(500);
      res.redirect(url);
    });

  } catch (error) {
    res.status(500).send("Cannot start login");
  }
});

// Google Callback
app.get("/auth/google/callback", async (req, res) => {
  try {
    const { code, state } = req.query;
    const oauth = req.session.oauth;

    // ตรวจสอบ State
    if (
      !oauth ||
      !state ||
      state !== oauth.state ||
      Date.now() - oauth.createdAt > 600000
    ) {
      return res.status(400).send("Invalid state");
    }

    delete req.session.oauth;

    if (typeof code !== "string") {
      return res.status(400).send("Missing code");
    }

    // แลก Token ด้วย PKCE
    const { tokens } = await googleClient.getToken({
      code,
      codeVerifier: oauth.codeVerifier
    });

    // ตรวจสอบ ID Token
    const ticket = await googleClient.verifyIdToken({
      idToken: tokens.id_token,
      audience: process.env.GOOGLE_CLIENT_ID
    });

    const payload = ticket.getPayload();

    // ตรวจสอบอีเมล
    if (!payload.email_verified || !payload.email) {
      return res.status(403).send("Email not verified");
    }

    // ตรวจสอบ Domain
    const domain = payload.email.split("@")[1].toLowerCase();

    if (domain !== process.env.ALLOWED_DOMAIN.toLowerCase()) {
      return res.status(403).send(
        "403 Forbidden - Email domain not allowed"
      );
    }

    // บันทึก User ลง SQLite
    db.prepare(`
      INSERT INTO users (google_sub, name, email, picture)
      VALUES (?, ?, ?, ?)
      ON CONFLICT(google_sub) DO UPDATE SET
        name = excluded.name,
        email = excluded.email,
        picture = excluded.picture
    `).run(
      payload.sub,
      payload.name || "",
      payload.email,
      payload.picture || ""
    );

    const user = db.prepare(`
      SELECT id, name, email
      FROM users
      WHERE google_sub = ?
    `).get(payload.sub);

    // สร้าง Session
    req.session.regenerate(err => {
      if (err) return res.sendStatus(500);

      req.session.user = user;

      req.session.save(err => {
        if (err) return res.sendStatus(500);
        res.redirect("/");
      });
    });

  } catch (error) {
    console.error("Login error:", error.name);
    res.status(500).send("Google Login Failed");
  }
});

// ตรวจสอบสถานะ Login
app.get("/auth/me", (req, res) => {
  if (!req.session.user) {
    return res.status(401).json({
      message: "Not logged in"
    });
  }

  res.json(req.session.user);
});

// Logout
app.post("/auth/logout", (req, res) => {
  req.session.destroy(err => {
    if (err) return res.sendStatus(500);

    res.clearCookie("connect.sid", { path: "/" });
    res.redirect("/");
  });
});

// เปิด Server
app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});