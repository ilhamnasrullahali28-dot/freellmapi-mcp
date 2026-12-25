import crypto from "node:crypto";

export function createOAuthSystem(options = {}) {
  const {
    password,
    secret,
    getIssuer,
    codeTtlMs = 5 * 60 * 1000,
    accessTokenTtlSec = 30 * 24 * 3600,
    refreshTokenTtlSec = 90 * 24 * 3600
  } = options;

  if (!password) throw new Error("OAuth password wajib diatur.");
  if (!secret) throw new Error("OAuth secret wajib diatur.");

  const authCodes = new Map();
  const clients = new Map();
  const revokedTokens = new Set();

  setInterval(() => {
    const now = Date.now();
    for (const [code, data] of authCodes.entries()) {
      if (now > data.exp) authCodes.delete(code);
    }
  }, 60 * 1000).unref();

  function signToken(payload) {
    const jti = crypto.randomBytes(12).toString("hex");
    const data = Buffer.from(JSON.stringify({ ...payload, jti })).toString("base64url");
    const sig = crypto.createHmac("sha256", secret).update(data).digest("base64url");
    return `${data}.${sig}`;
  }

  function verifyToken(token) {
    if (!token || typeof token !== "string" || !token.includes(".")) return null;
    const [data, sig] = token.split(".");
    const expected = crypto.createHmac("sha256", secret).update(data).digest("base64url");

    const sigBuf = Buffer.from(sig);
    const expBuf = Buffer.from(expected);
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return null;
    }

    try {
      const payload = JSON.parse(Buffer.from(data, "base64url").toString("utf8"));
      if (payload.jti && revokedTokens.has(payload.jti)) return null;
      if (payload.exp && Date.now() > payload.exp) return null;
      return payload;
    } catch {
      return null;
    }
  }

  function verifyPkce(verifier, challenge, method) {
    if (!challenge) return true;
    if (!verifier) return false;
    if (method === "S256") {
      const hash = crypto.createHash("sha256").update(verifier).digest("base64url");
      return hash === challenge;
    }
    return verifier === challenge;
  }

  async function readBody(req) {
    let body = "";
    for await (const chunk of req) {
      body += chunk;
      if (body.length > 1048576) throw new Error("Payload terlalu besar");
    }
    return body;
  }

  function sendJson(res, status, data, extraHeaders = {}) {
    res.writeHead(status, { "Content-Type": "application/json", ...extraHeaders });
    res.end(JSON.stringify(data));
  }

  function authenticateRequest(req, res) {
    const issuer = getIssuer(req);
    const authHeader = req.headers.authorization || "";
    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : null;
    const payload = verifyToken(token);

    if (!payload || payload.type !== "access") {
      sendJson(
        res,
        401,
        { error: "unauthorized", message: "Bearer token tidak valid atau kedaluwarsa" },
        { "WWW-Authenticate": `Bearer resource_metadata="${issuer}/.well-known/oauth-protected-resource"` }
      );
      return null;
    }
    return payload;
  }

  async function handleRequest(req, res, url) {
    const path = url.pathname;
    const issuer = getIssuer(req);

    if (path === "/.well-known/oauth-protected-resource" && req.method === "GET") {
      sendJson(res, 200, {
        resource: `${issuer}/mcp`,
        authorization_servers: [issuer],
        bearer_methods_supported: ["header"]
      });
      return true;
    }

    if (path === "/.well-known/oauth-authorization-server" && req.method === "GET") {
      sendJson(res, 200, {
        issuer,
        authorization_endpoint: `${issuer}/oauth/authorize`,
        token_endpoint: `${issuer}/oauth/token`,
        registration_endpoint: `${issuer}/oauth/register`,
        revocation_endpoint: `${issuer}/oauth/revoke`,
        response_types_supported: ["code"],
        grant_types_supported: ["authorization_code", "refresh_token"],
        code_challenge_methods_supported: ["S256", "plain"],
        token_endpoint_auth_methods_supported: ["none", "client_secret_post"]
      });
      return true;
    }

    if (path === "/oauth/register" && req.method === "POST") {
      try {
        const body = JSON.parse(await readBody(req));
        const client_id = "mcp_" + crypto.randomBytes(12).toString("hex");
        const clientData = {
          client_id,
          client_name: body.client_name || "MCP Client",
          redirect_uris: body.redirect_uris || [],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "none"
        };
        clients.set(client_id, clientData);
        sendJson(res, 201, clientData);
      } catch {
        sendJson(res, 400, { error: "invalid_client_metadata" });
      }
      return true;
    }

    if (path === "/oauth/authorize" && req.method === "GET") {
      const esc = (v) => (v || "").replace(/"/g, "&quot;");
      const client_id = esc(url.searchParams.get("client_id"));
      const redirect_uri = esc(url.searchParams.get("redirect_uri"));
      const state = esc(url.searchParams.get("state"));
      const code_challenge = esc(url.searchParams.get("code_challenge"));
      const code_challenge_method = esc(url.searchParams.get("code_challenge_method") || "plain");

      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end(`<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Otorisasi FreeLLMAPI MCP</title>
  <style>
    body{font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;display:flex;justify-content:center;align-items:center;height:100vh;margin:0}
    .card{background:#1e293b;padding:2rem;border-radius:12px;width:100%;max-width:360px;box-shadow:0 10px 25px rgba(0,0,0,.4)}
    h2{margin-top:0;font-size:1.25rem} p{color:#94a3b8;font-size:.9rem}
    input{width:100%;padding:.75rem;margin:.75rem 0 1rem;border-radius:8px;border:1px solid #334155;background:#0f172a;color:#fff;box-sizing:border-box}
    button{width:100%;padding:.75rem;border:none;border-radius:8px;background:#3b82f6;color:#fff;font-weight:600;cursor:pointer}
    button:hover{background:#2563eb}
  </style>
</head>
<body>
  <form class="card" method="POST" action="/oauth/authorize">
    <h2>Hubungkan FreeLLMAPI MCP</h2>
    <p>Masukkan password akses server untuk mengizinkan klien MCP terhubung.</p>
    <input type="hidden" name="client_id" value="${client_id}">
    <input type="hidden" name="redirect_uri" value="${redirect_uri}">
    <input type="hidden" name="state" value="${state}">
    <input type="hidden" name="code_challenge" value="${code_challenge}">
    <input type="hidden" name="code_challenge_method" value="${code_challenge_method}">
    <input type="password" name="password" placeholder="Password Akses" required autofocus>
    <button type="submit">Izinkan Akses</button>
  </form>
</body>
</html>`);
      return true;
    }

    if (path === "/oauth/authorize" && req.method === "POST") {
      const params = new URLSearchParams(await readBody(req));
      const inputPassword = params.get("password");
      const redirect_uri = params.get("redirect_uri");
      const state = params.get("state");

      if (inputPassword !== password) {
        res.writeHead(401, { "Content-Type": "text/html; charset=utf-8" });
        res.end("Password salah. Silakan kembali dan coba lagi.");
        return true;
      }

      if (!redirect_uri) {
        sendJson(res, 400, { error: "invalid_request", error_description: "redirect_uri wajib ada" });
        return true;
      }

      const code = crypto.randomBytes(24).toString("hex");
      authCodes.set(code, {
        client_id: params.get("client_id"),
        redirect_uri,
        code_challenge: params.get("code_challenge"),
        code_challenge_method: params.get("code_challenge_method"),
        exp: Date.now() + codeTtlMs
      });

      const target = new URL(redirect_uri);
      target.searchParams.set("code", code);
      if (state) target.searchParams.set("state", state);

      res.writeHead(302, { Location: target.toString() });
      res.end();
      return true;
    }

    if (path === "/oauth/token" && req.method === "POST") {
      const raw = await readBody(req);
      const contentType = req.headers["content-type"] || "";
      const params = contentType.includes("application/json")
        ? new URLSearchParams(JSON.parse(raw))
        : new URLSearchParams(raw);

      const grant_type = params.get("grant_type");

      if (grant_type === "authorization_code") {
        const code = params.get("code");
        const verifier = params.get("code_verifier");
        const record = authCodes.get(code);
        authCodes.delete(code);

        if (!record || Date.now() > record.exp) {
          sendJson(res, 400, { error: "invalid_grant" });
          return true;
        }

        if (!verifyPkce(verifier, record.code_challenge, record.code_challenge_method)) {
          sendJson(res, 400, { error: "invalid_grant", error_description: "Verifikasi PKCE gagal" });
          return true;
        }

        const access_token = signToken({
          sub: "mcp-user",
          type: "access",
          exp: Date.now() + accessTokenTtlSec * 1000
        });
        const refresh_token = signToken({
          sub: "mcp-user",
          type: "refresh",
          exp: Date.now() + refreshTokenTtlSec * 1000
        });

        sendJson(res, 200, {
          access_token,
          token_type: "Bearer",
          expires_in: accessTokenTtlSec,
          refresh_token
        });
        return true;
      }

      if (grant_type === "refresh_token") {
        const rt = verifyToken(params.get("refresh_token"));
        if (!rt || rt.type !== "refresh") {
          sendJson(res, 400, { error: "invalid_grant" });
          return true;
        }

        const access_token = signToken({
          sub: rt.sub,
          type: "access",
          exp: Date.now() + accessTokenTtlSec * 1000
        });

        sendJson(res, 200, {
          access_token,
          token_type: "Bearer",
          expires_in: accessTokenTtlSec
        });
        return true;
      }

      sendJson(res, 400, { error: "unsupported_grant_type" });
      return true;
    }

    if (path === "/oauth/revoke" && req.method === "POST") {
      const raw = await readBody(req);
      const contentType = req.headers["content-type"] || "";
      const params = contentType.includes("application/json")
        ? new URLSearchParams(JSON.parse(raw))
        : new URLSearchParams(raw);

      const token = params.get("token");
      const decoded = verifyToken(token);
      if (decoded?.jti) {
        revokedTokens.add(decoded.jti);
      }
      sendJson(res, 200, { revoked: true });
      return true;
    }

    return false;
  }

  return {
    handleRequest,
    authenticateRequest,
    signToken,
    verifyToken
  };
}
