import http from "node:http";
import crypto from "node:crypto";
import { createOAuthSystem } from "./oauth.mjs";

const FREELLMAPI_KEY = process.env.FREELLMAPI_KEY;
if (!FREELLMAPI_KEY) throw new Error("Set FREELLMAPI_KEY before starting.");

const BASE_API = (process.env.FREELLMAPI_BASE_URL || "https://freellmapi.com/v1").replace(/\/$/, "");
const PORT = Number(process.env.PORT || 8787);

const oauth = createOAuthSystem({
  password: process.env.OAUTH_PASSWORD || FREELLMAPI_KEY,
  secret: process.env.OAUTH_SECRET || crypto.createHash("sha256").update(FREELLMAPI_KEY).digest("hex"),
  getIssuer: (req) => {
    if (process.env.APP_URL) return process.env.APP_URL.replace(/\/$/, "");
    const proto = req.headers["x-forwarded-proto"] || "http";
    const host = req.headers["x-forwarded-host"] || req.headers.host || `localhost:${PORT}`;
    return `${proto}://${host}`;
  }
});

const tools = [
  {
    name: "list_models",
    description: "List available models from FreeLLMAPI.",
    inputSchema: { type: "object", properties: {} }
  },
  {
    name: "chat",
    description: "Send a message to a model.",
    inputSchema: {
      type: "object",
      properties: {
        model: { type: "string", description: "Model ID" },
        message: { type: "string", description: "User prompt message" }
      },
      required: ["model", "message"]
    }
  }
];

async function readBody(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 1048576) throw new Error("Payload too large");
  }
  return body;
}

async function api(path, body) {
  const r = await fetch(BASE_API + path, {
    method: body ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + FREELLMAPI_KEY,
      "Content-Type": "application/json"
    },
    ...(body ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(120000)
  });
  if (!r.ok) throw new Error("Upstream HTTP " + r.status);
  return r.json();
}

async function dispatch(m) {
  switch (m.method) {
    case "initialize":
      return {
        protocolVersion: ["2025-11-25", "2025-06-18", "2025-03-26"].includes(m.params?.protocolVersion)
          ? m.params.protocolVersion
          : "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "freellmapi-mcp-oauth", version: "2.0.0" }
      };
    case "ping":
      return {};
    case "tools/list":
      return { tools };
    case "tools/call": {
      const { name, arguments: a = {} } = m.params || {};
      try {
        let data;
        if (name === "list_models") {
          data = await api("/models");
        } else if (name === "chat" && typeof a.model === "string" && typeof a.message === "string") {
          data = await api("/chat/completions", {
            model: a.model,
            messages: [{ role: "user", content: a.message }],
            stream: false
          });
          data = data.choices?.[0]?.message?.content ?? data;
        } else {
          throw new Error("Unknown tool or invalid arguments");
        }
        return {
          content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data) }]
        };
      } catch (e) {
        return { isError: true, content: [{ type: "text", text: e.message }] };
      }
    }
    default:
      throw new Error("Method not found");
  }
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || "localhost"}`);

  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Mcp-Session-Id");
  if (req.method === "OPTIONS") {
    res.writeHead(204);
    res.end();
    return;
  }

  if (url.pathname === "/" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ status: "ok", service: "freellmapi-mcp", oauth: true }));
    return;
  }

  if (await oauth.handleRequest(req, res, url)) return;

  if (url.pathname === "/mcp") {
    const user = oauth.authenticateRequest(req, res);
    if (!user) return;

    if (req.method !== "POST") {
      res.writeHead(405);
      res.end();
      return;
    }

    try {
      const m = JSON.parse(await readBody(req));
      if (m.id === undefined) {
        res.writeHead(202);
        res.end();
        return;
      }

      let reply;
      try {
        reply = { jsonrpc: "2.0", id: m.id, result: await dispatch(m) };
      } catch {
        reply = { jsonrpc: "2.0", id: m.id, error: { code: -32601, message: "Method not found" } };
      }

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(reply));
    } catch {
      res.writeHead(400);
      res.end();
    }
    return;
  }

  res.writeHead(404);
  res.end("Not Found");
}).listen(PORT, "0.0.0.0", () => console.log(`MCP OAuth Server running on port ${PORT}`));
