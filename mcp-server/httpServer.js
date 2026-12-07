import express from "express";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createCyberGuardServer } from "./createServer.js";

/**
 * Inicia el endpoint MCP sobre Streamable HTTP (modo stateless JSON/SSE) para portal web, agente IA y n8n.
 */
export async function startMcpHttpServer({
  db,
  host = process.env.MCP_HTTP_HOST || "127.0.0.1",
  port = Number(process.env.MCP_HTTP_PORT || 3081)
}) {
  const app = express();
  app.disable("x-powered-by");
  app.use(express.json({ limit: "512kb" }));

  app.get("/health", (_req, res) => {
    res.json({ status: "OK", transport: "streamable-http", endpoint: "/mcp" });
  });

  app.post("/mcp", async (req, res) => {
    const server = createCyberGuardServer(db);
    const transport = new StreamableHTTPServerTransport({
      sessionIdGenerator: undefined,
      enableJsonResponse: true
    });

    res.on("close", () => {
      transport.close().catch(() => {});
      server.close().catch(() => {});
    });

    try {
      await server.connect(transport);
      await transport.handleRequest(req, res, req.body);
    } catch (err) {
      console.error("[MCP-HTTP Error]", err.message);
      if (!res.headersSent) {
        res.status(500).json({
          jsonrpc: "2.0",
          error: { code: -32603, message: "Error interno en servidor MCP HTTP" },
          id: null
        });
      }
    }
  });

  app.get("/mcp", (_req, res) => {
    res.status(405).json({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Método GET no habilitado en modo stateless; use POST /mcp." },
      id: null
    });
  });

  app.delete("/mcp", (_req, res) => {
    res.status(405).json({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Sesiones no requeridas en modo stateless." },
      id: null
    });
  });

  const httpServer = await new Promise((resolve, reject) => {
    const srv = app.listen(port, host, () => resolve(srv));
    srv.on("error", reject);
  });

  const address = httpServer.address();
  const actualPort = typeof address === "object" && address ? address.port : port;
  const url = `http://${host === "0.0.0.0" ? "127.0.0.1" : host}:${actualPort}/mcp`;

  return {
    app,
    httpServer,
    port: actualPort,
    url,
    close: () =>
      new Promise((resolve) => {
        httpServer.close(() => resolve());
      })
  };
}
