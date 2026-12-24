
const COOKIE_NAME = "__Host-eglise_session";
const SESSION_DURATION = 8 * 60 * 60;
const MAX_FILE_SIZE = 100 * 1024 * 1024;

const ALLOWED_TYPES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "video/mp4",
  "video/webm",
  "audio/mpeg",
  "audio/mp4",
  "audio/ogg",
  "application/pdf"
]);

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers
    }
  });
}

function base64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64url(value) {
  const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized);
  return Uint8Array.from(binary, c => c.charCodeAt(0));
}

async function sign(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"]
  );

  return new Uint8Array(
    await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value))
  );
}

async function createSession(secret) {
  const payload = base64url(new TextEncoder().encode(JSON.stringify({
    exp: Math.floor(Date.now() / 1000) + SESSION_DURATION
  })));

  const signature = base64url(await sign(payload, secret));
  return `${payload}.${signature}`;
}

async function verifySession(request, secret) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(new RegExp(`(?:^|;\\s*)${COOKIE_NAME}=([^;]+)`));

  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(secret),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      decodeBase64url(parts[1]),
      new TextEncoder().encode(parts[0])
    );

    if (!valid) return false;

    const payload = JSON.parse(
      new TextDecoder().decode(decodeBase64url(parts[0]))
    );

    return Number.isInteger(payload.exp) &&
      payload.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function cookieHeader(value, maxAge) {
  return `${COOKIE_NAME}=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
}

function safeText(value, maxLength) {
  return typeof value === "string"
    ? value.trim().slice(0, maxLength)
    : "";
}

function randomId() {
  return crypto.randomUUID();
}

async function initializeDatabase(db) {
  await db.prepare(`
    CREATE TABLE IF NOT EXISTS publications (
      id TEXT PRIMARY KEY,
      title TEXT NOT NULL,
      category TEXT NOT NULL,
      summary TEXT DEFAULT '',
      content TEXT DEFAULT '',
      media_key TEXT DEFAULT '',
      media_type TEXT DEFAULT '',
      media_name TEXT DEFAULT '',
      created_at TEXT NOT NULL
    )
  `).run();
}

function checkOrigin(request) {
  const origin = request.headers.get("Origin");
  if (!origin) return true;

  try {
    return new URL(origin).host === new URL(request.url).host;
  } catch {
    return false;
  }
}

async function requireAdmin(request, env) {
  if (!env.SESSION_SECRET) return false;
  return verifySession(request, env.SESSION_SECRET);
}

async function handleApi(request, env, pathname) {
  if (!env.DB || !env.MEDIA) {
    return json({ success: false, message: "Services D1 ou R2 non configurés." }, 503);
  }

  await initializeDatabase(env.DB);

  if (pathname === "/api/admin/login" && request.method === "POST") {
    if (!checkOrigin(request)) {
      return json({ success: false, message: "Requête refusée." }, 403);
    }

    if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD || !env.SESSION_SECRET) {
      return json({ success: false, message: "Configuration administrateur incomplète." }, 503);
    }

    let body;
    try {
      body = await request.json();
    } catch {
      return json({ success: false, message: "Données de connexion invalides." }, 400);
    }

    const email = safeText(body.email, 254).toLowerCase();
    const password = typeof body.password === "string" ? body.password : "";

    if (email !== env.ADMIN_EMAIL.toLowerCase() || password !== env.ADMIN_PASSWORD) {
      return json({ success: false, message: "Adresse e-mail ou mot de passe incorrect." }, 401);
    }

    const session = await createSession(env.SESSION_SECRET);

    return json(
      { success: true },
      200,
      { "Set-Cookie": cookieHeader(session, SESSION_DURATION) }
    );
  }

  if (pathname === "/api/admin/logout" && request.method === "POST") {
    return json(
      { success: true },
      200,
      { "Set-Cookie": cookieHeader("", 0) }
    );
  }

  if (pathname === "/api/publications" && request.method === "GET") {
    const result = await env.DB.prepare(`
      SELECT id, title, category, summary, content,
             media_key, media_type, media_name, created_at
      FROM publications
      ORDER BY created_at DESC
      LIMIT 100
    `).all();

    return json({ success: true, publications: result.results || [] });
  }

  if (pathname.startsWith("/api/admin/")) {
    if (!await requireAdmin(request, env)) {
      return json({ success: false, message: "Accès administrateur requis." }, 401);
    }

    if (!checkOrigin(request)) {
      return json({ success: false, message: "Requête refusée." }, 403);
    }

    if (pathname === "/api/admin/publications" && request.method === "POST") {
      const form = await request.formData();

      const title = safeText(form.get("title"), 180);
      const category = safeText(form.get("category"), 50);
      const summary = safeText(form.get("summary"), 1000);
      const content = safeText(form.get("content"), 30000);
      const file = form.get("file");

      if (!title || !category) {
        return json({ success: false, message: "Le titre et la catégorie sont obligatoires." }, 400);
      }

      let mediaKey = "";
      let mediaType = "";
      let mediaName = "";

      if (file && typeof file === "object" && file.size > 0) {
        if (file.size > MAX_FILE_SIZE) {
          return json({ success: false, message: "Fichier trop volumineux. Maximum : 100 Mo." }, 413);
        }

        mediaType = file.type || "application/octet-stream";

        if (!ALLOWED_TYPES.has(mediaType)) {
          return json({ success: false, message: "Type de fichier non autorisé." }, 415);
        }

        mediaKey = `${randomId()}`;
        mediaName = safeText(file.name, 150);

        await env.MEDIA.put(mediaKey, file.stream(), {
          httpMetadata: { contentType: mediaType }
        });
      }

      const id = randomId();

      await env.DB.prepare(`
        INSERT INTO publications
        (id, title, category, summary, content, media_key,
         media_type, media_name, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      `).bind(
        id,
        title,
        category,
        summary,
        content,
        mediaKey,
        mediaType,
        mediaName,
        new Date().toISOString()
      ).run();

      return json({ success: true, id }, 201);
    }

    const deleteMatch = pathname.match(/^\/api\/admin\/publications\/([a-f0-9-]+)$/i);

    if (deleteMatch && request.method === "DELETE") {
      const id = deleteMatch[1];

      const publication = await env.DB.prepare(
        "SELECT media_key FROM publications WHERE id = ?"
      ).bind(id).first();

      if (!publication) {
        return json({ success: false, message: "Publication introuvable." }, 404);
      }

      if (publication.media_key) {
        await env.MEDIA.delete(publication.media_key);
      }

      await env.DB.prepare(
        "DELETE FROM publications WHERE id = ?"
      ).bind(id).run();

      return json({ success: true });
    }
  }

  if (pathname.startsWith("/api/media/") && request.method === "GET") {
    const key = pathname.slice("/api/media/".length);

    if (!/^[a-f0-9-]{36}$/i.test(key)) {
      return new Response("Fichier introuvable.", { status: 404 });
    }

    const object = await env.MEDIA.get(key);
    if (!object) return new Response("Fichier introuvable.", { status: 404 });

    const headers = new Headers();
    object.writeHttpMetadata(headers);
    headers.set("ETag", object.httpEtag);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Cache-Control", "public, max-age=3600");

    return new Response(object.body, { headers });
  }

  return json({ success: false, message: "Route introuvable." }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const pathname = url.pathname;

    try {
      if (pathname.startsWith("/api/")) {
        return await handleApi(request, env, pathname);
      }

      if (env.ASSETS) {
        return await env.ASSETS.fetch(request);
      }

      return new Response("Site en cours de configuration.", { status: 503 });
    } catch (error) {
      console.error("Worker error:", error);
      return json({
        success: false,
        message: "Une erreur interne est survenue. Réessayez plus tard."
      }, 500);
    }
  }
};
