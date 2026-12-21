import { describe, expect, it, jest, beforeEach } from "@jest/globals";
import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";

type FetchLike = (url: string, init?: unknown) => Promise<unknown>;
const fetchMock = jest.fn<FetchLike>();
jest.unstable_mockModule("node-fetch", () => ({ default: fetchMock }) as unknown as typeof import("node-fetch"));

const { registerAlertTools } = await import("./alerts.js");

interface ToolResult {
  content: { type: string; text: string }[];
  isError?: boolean;
}
interface Registered {
  inputSchema: z.ZodRawShape;
  callback: (args: Record<string, unknown>) => Promise<ToolResult>;
}
interface SentRequest {
  url: string;
  method: string;
  body: Record<string, unknown> | undefined;
}

const tools = new Map<string, Registered>();
const server = {
  registerTool: (name: string, config: { inputSchema: z.ZodRawShape }, callback: Registered["callback"]) =>
    tools.set(name, { inputSchema: config.inputSchema, callback }),
};
registerAlertTools(server as unknown as McpServer, "https://api.example.test", () => "test-key");

const WS = "11111111-1111-1111-1111-111111111111";
const ALERT = "22222222-2222-2222-2222-222222222222";
const ALERT_PATH = `/v2/workspaces/${WS}/alerts/${ALERT}`;

const ok = (body: unknown) => ({ ok: true, status: 200, text: async () => JSON.stringify(body), headers: { get: () => null } });
const storedAlert = { id: ALERT, name: "Stored alert" };

/** call validates args against the tool's input schema, as the MCP SDK does, then runs the tool. */
async function call(name: string, args: Record<string, unknown>): Promise<ToolResult> {
  const tool = tools.get(name);
  if (!tool) throw new Error(`tool ${name} not registered`);
  return tool.callback(z.object(tool.inputSchema).parse(args));
}

function sent(): SentRequest[] {
  return fetchMock.mock.calls.map(([url, init]) => {
    const { method, body } = init as { method: string; body?: string };
    return { url: new URL(url).pathname, method, body: body === undefined ? undefined : JSON.parse(body) };
  });
}

const createArgs = {
  workspace_id: WS,
  name: "Malicious scanners",
  query: "classification:malicious",
  schedule: { type: "daily", time_of_day: "09:00" },
  recipients: [{ type: "email", value: "soc@example.com" }],
};

beforeEach(() => {
  fetchMock.mockReset();
  fetchMock.mockResolvedValue(ok(storedAlert));
});

describe("create-alert", () => {
  it("sends the silence period beside the schedule", async () => {
    const result = await call("create-alert", { ...createArgs, silence_period: 3, silence_period_unit: "day" });
    expect(result.isError).toBeUndefined();
    const [req] = sent();
    expect(req.method).toBe("POST");
    expect(req.url).toBe(`/v2/workspaces/${WS}/alerts`);
    expect(req.body).toMatchObject({ schedule: createArgs.schedule, silence_period: 3, silence_period_unit: "day" });
  });

  it("sends no silence when none is given", async () => {
    await call("create-alert", createArgs);
    const [req] = sent();
    expect(req.body).not.toHaveProperty("silence_period");
    expect(req.body).not.toHaveProperty("silence_period_unit");
  });

  it("refuses a silence period without its unit, before any request", async () => {
    const result = await call("create-alert", { ...createArgs, silence_period: 3 });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("silence_period and silence_period_unit must be given together");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it.each([
    [0, "day"],
    [1.5, "day"],
    [-2, "week"],
    [1, "month"],
  ])("rejects silence_period %p %p at the input schema", async (period, unit) => {
    await expect(call("create-alert", { ...createArgs, silence_period: period, silence_period_unit: unit })).rejects.toThrow(
      z.ZodError,
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("passes a recipient's format through", async () => {
    await call("create-alert", {
      ...createArgs,
      recipients: [{ type: "webhook", value: "https://hooks.example.com/x", format: "slack" }],
    });
    const [req] = sent();
    expect(req.body?.recipients).toEqual([{ type: "webhook", value: "https://hooks.example.com/x", format: "slack" }]);
  });

  it("returns the API's validation message as a readable error", async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 400,
      text: async () => JSON.stringify({ error: "silence period must be longer than the schedule interval" }),
      headers: { get: () => null },
    });
    const result = await call("create-alert", { ...createArgs, silence_period: 1, silence_period_unit: "hour" });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toBe(
      "Invalid request (400): the GreyNoise API said: silence period must be longer than the schedule interval",
    );
  });
});
