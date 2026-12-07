import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { initDatabase } from "../data/seed.js";
import { createCyberGuardServer } from "./createServer.js";
import { startMcpHttpServer } from "./httpServer.js";

const db = initDatabase();
const useHttp = process.argv.includes("--http") || process.env.MCP_TRANSPORT === "http";

if (useHttp) {
  const srv = await startMcpHttpServer({ db });
  console.log(`CyberGuard MCP Server iniciado (HTTP) en ${srv.url} - 10 tools, 6 resources, 4 prompts`);
  process.on("SIGINT", async () => {
    await srv.close();
    db.close();
    process.exit(0);
  });
} else {
  const server = createCyberGuardServer(db);
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error("CyberGuard MCP Server iniciado (stdio) - 10 tools, 6 resources, 4 prompts");
}
