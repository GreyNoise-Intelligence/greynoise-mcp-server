import { describe, expect, it } from "@jest/globals";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerAllTools } from "./register-all.js";

interface ToolConfig {
  title?: string;
  annotations?: { readOnlyHint?: boolean; destructiveHint?: boolean };
}

const fileToolNames = ["get-session-pcap", "export-sessions-pcap", "export-session-data"];

function registeredTools(fileTools?: boolean): [string, ToolConfig][] {
  const tools: [string, ToolConfig][] = [];
  const server = { registerTool: (name: string, config: ToolConfig) => tools.push([name, config]) };
  registerAllTools(server as unknown as McpServer, "https://api.example.test", () => "key", { fileTools });
  return tools;
}

describe("registerAllTools", () => {
  it("registers tools", () => {
    expect(registeredTools().length).toBeGreaterThan(0);
  });

  it("registers the file tools by default", () => {
    const names = registeredTools().map(([name]) => name);
    expect(names).toEqual(expect.arrayContaining(fileToolNames));
  });

  it("leaves out only the file tools when fileTools is false", () => {
    const all = registeredTools().map(([name]) => name);
    const remote = registeredTools(false).map(([name]) => name);
    expect(remote).toEqual(all.filter((name) => !fileToolNames.includes(name)));
  });

  it.each(registeredTools())("%s has a title and declares read-only or destructive", (_name, config) => {
    expect(config.title).toBeTruthy();
    const { readOnlyHint, destructiveHint } = config.annotations ?? {};
    expect(readOnlyHint === true || typeof destructiveHint === "boolean").toBe(true);
  });
});
