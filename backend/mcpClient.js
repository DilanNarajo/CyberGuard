import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SERVER_SCRIPT = join(__dirname, "..", "mcp-server", "server.js");

class CyberGuardMcpClient {
  constructor() {
    this.client = null;
    this.transport = null;
    this.connected = false;
    this.transportMode = (process.env.MCP_TRANSPORT || "http").toLowerCase() === "stdio" ? "STDIO" : "HTTP";
    this.httpUrl = process.env.MCP_HTTP_URL || "http://127.0.0.1:3081/mcp";
    this.traces = [];
    this.traceSeq = 1;
  }

  recordTrace({ caller, operation, target, args, durationMs, status, preview, error }) {
    const entry = {
      id: this.traceSeq++,
      timestamp: new Date().toISOString(),
      caller,
      operation,
      target,
      args: args || {},
      durationMs,
      status,
      transport: this.transportMode,
      preview: preview ? String(preview).slice(0, 260) : "",
      error: error || null
    };
    this.traces.unshift(entry);
    if (this.traces.length > 120) this.traces.pop();
    return entry;
  }

  async connect(overrideUrl) {
    if (this.connected && this.client) return;
    if (overrideUrl) this.httpUrl = overrideUrl;

    const mode = (process.env.MCP_TRANSPORT || "http").toLowerCase();
    if (mode === "stdio") {
      this.transportMode = "STDIO";
      this.transport = new StdioClientTransport({
        command: process.execPath,
        args: [SERVER_SCRIPT],
        stderr: "pipe"
      });
      if (this.transport.stderr) {
        this.transport.stderr.on("data", (chunk) => {
          const line = chunk.toString().trim();
          if (line) console.log(`[MCP-SERVER] ${line}`);
        });
      }
    } else {
      this.transportMode = "HTTP";
      this.transport = new StreamableHTTPClientTransport(new URL(this.httpUrl));
    }

    this.client = new Client(
      { name: "cyberguard-backend-client", version: "2.0.0" },
      { capabilities: {} }
    );

    await this.client.connect(this.transport);
    this.connected = true;
  }

  async ensureConnected() {
    if (!this.connected || !this.client) {
      await this.connect();
    }
  }

  async listTools(caller = "SYSTEM") {
    await this.ensureConnected();
    const start = Date.now();
    try {
      const res = await this.client.listTools();
      this.recordTrace({
        caller,
        operation: "tools/list",
        target: "mcp-server",
        durationMs: Date.now() - start,
        status: "OK",
        preview: `${res.tools.length} herramientas registradas`
      });
      return res.tools;
    } catch (err) {
      this.recordTrace({
        caller,
        operation: "tools/list",
        target: "mcp-server",
        durationMs: Date.now() - start,
        status: "ERROR",
        error: err.message
      });
      throw err;
    }
  }

  async listResources(caller = "SYSTEM") {
    await this.ensureConnected();
    const start = Date.now();
    try {
      const [res, tpl] = await Promise.all([
        this.client.listResources(),
        this.client.listResourceTemplates()
      ]);
      this.recordTrace({
        caller,
        operation: "resources/list",
        target: "mcp-server",
        durationMs: Date.now() - start,
        status: "OK",
        preview: `${res.resources.length} recursos, ${tpl.resourceTemplates.length} plantillas URI`
      });
      return { resources: res.resources, resourceTemplates: tpl.resourceTemplates };
    } catch (err) {
      this.recordTrace({
        caller,
        operation: "resources/list",
        target: "mcp-server",
        durationMs: Date.now() - start,
        status: "ERROR",
        error: err.message
      });
      throw err;
    }
  }

  async listPrompts() {
    await this.ensureConnected();
    const res = await this.client.listPrompts();
    return res.prompts;
  }

  async callTool(name, args = {}, caller = "BACKEND") {
    await this.ensureConnected();
    const start = Date.now();
    try {
      const result = await this.client.callTool({ name, arguments: args });
      const text = (result.content || [])
        .filter((c) => c.type === "text")
        .map((c) => c.text)
        .join("\n");

      if (result.isError) {
        const errMsg = text || `Error ejecutando tool ${name}`;
        this.recordTrace({
          caller,
          operation: "tools/call",
          target: name,
          args,
          durationMs: Date.now() - start,
          status: "ERROR",
          error: errMsg
        });
        throw new Error(errMsg);
      }

      let parsed = null;
      try {
        parsed = JSON.parse(text);
      } catch {
        parsed = { text };
      }

      this.recordTrace({
        caller,
        operation: "tools/call",
        target: name,
        args,
        durationMs: Date.now() - start,
        status: "OK",
        preview: text.replace(/\s+/g, " ").slice(0, 220)
      });

      return { raw: text, data: parsed, durationMs: Date.now() - start };
    } catch (err) {
      if (!this.traces[0] || this.traces[0].target !== name || this.traces[0].status !== "ERROR") {
        this.recordTrace({
          caller,
          operation: "tools/call",
          target: name,
          args,
          durationMs: Date.now() - start,
          status: "ERROR",
          error: err.message
        });
      }
      throw err;
    }
  }

  async readResource(uri, caller = "BACKEND") {
    await this.ensureConnected();
    const start = Date.now();
    try {
      const result = await this.client.readResource({ uri });
      const first = result.contents?.[0];
      const text = first?.text || "";
      const mimeType = first?.mimeType || "text/plain";

      this.recordTrace({
        caller,
        operation: "resources/read",
        target: uri,
        args: { uri },
        durationMs: Date.now() - start,
        status: "OK",
        preview: `${mimeType} (${text.length} bytes)`
      });

      return { uri, mimeType, text, durationMs: Date.now() - start };
    } catch (err) {
      this.recordTrace({
        caller,
        operation: "resources/read",
        target: uri,
        args: { uri },
        durationMs: Date.now() - start,
        status: "ERROR",
        error: err.message
      });
      throw err;
    }
  }

  getTraces(limit = 50) {
    return this.traces.slice(0, limit);
  }

  clearTraces() {
    this.traces = [];
  }

  async close() {
    if (this.client) {
      await this.client.close();
      this.connected = false;
      this.client = null;
    }
  }
}

export const mcpClient = new CyberGuardMcpClient();
