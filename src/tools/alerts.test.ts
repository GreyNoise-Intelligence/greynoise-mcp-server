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

  it("refuses a Slack format on an email recipient before any request", async () => {
    const result = await call("create-alert", {
      ...createArgs,
      recipients: [{ type: "email", value: "soc@example.com", format: "slack" }],
    });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("only for webhook recipients");
    expect(fetchMock).not.toHaveBeenCalled();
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

describe("update-alert", () => {
  const target = { workspace_id: WS, alert_id: ALERT };

  it("sends a name-only update as a PATCH carrying only the name", async () => {
    const result = await call("update-alert", { ...target, name: "Renamed" });
    expect(result.isError).toBeUndefined();
    expect(sent()).toEqual([{ url: ALERT_PATH, method: "PATCH", body: { name: "Renamed" } }]);
  });

  it("sends a silence period as a pair", async () => {
    await call("update-alert", { ...target, silence_period: 2, silence_period_unit: "week" });
    expect(sent()[0].body).toEqual({ silence_period: 2, silence_period_unit: "week" });
  });

  it("sends no silence when the update leaves it out", async () => {
    await call("update-alert", { ...target, query: "tags:mirai", schedule: { type: "weekly", day_of_week: "monday" } });
    const [req] = sent();
    expect(req.body).toEqual({
      parameters: [{ type: "query", value: "tags:mirai" }],
      schedule: { type: "weekly", day_of_week: "monday" },
    });
  });

  it("clears the silence when both halves are null", async () => {
    await call("update-alert", { ...target, silence_period: null, silence_period_unit: null });
    expect(sent()[0].body).toEqual({ silence_period: null, silence_period_unit: null });
  });

  it.each([
    [{ silence_period: 2 }],
    [{ silence_period_unit: "day" }],
    [{ silence_period: null }],
    [{ silence_period: null, silence_period_unit: "day" }],
    [{ silence_period: 2, silence_period_unit: null }],
  ])("refuses the one-sided silence %p before any request", async (silence) => {
    const result = await call("update-alert", { ...target, name: "Renamed", ...silence });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("silence_period and silence_period_unit must be given together");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("names the changed fields as the caller gave them", async () => {
    const result = await call("update-alert", {
      ...target,
      name: "Renamed",
      query: "tags:mirai",
      silence_period: 1,
      silence_period_unit: "week",
    });
    expect(result.content[0].text).toBe('Updated alert "Stored alert" (changed: name, query, silence period).');
  });

  it("refuses a Slack format on an email recipient before any request", async () => {
    const result = await call("update-alert", {
      ...target,
      recipients: [{ type: "email", value: "soc@example.com", format: "slack" }],
    });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("recipients[0]: the 'slack' format is only for webhook recipients");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refuses an update that changes nothing", async () => {
    const result = await call("update-alert", target);
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toContain("Nothing to update");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("sends recipients whole, with format, and leaves out headers the caller omitted", async () => {
    const recipients = [
      { type: "webhook", value: "https://hooks.example.com/slack", format: "slack" },
      { type: "webhook", value: "https://hooks.example.com/siem", headers: { Authorization: "Bearer t" } },
      { type: "webhook", value: "https://hooks.example.com/old", headers: null },
      { type: "email", value: "soc@example.com" },
    ];
    await call("update-alert", { ...target, recipients });
    const body = sent()[0].body;
    expect(body).toEqual({ recipients });
    const [slack] = body?.recipients as Record<string, unknown>[];
    expect(slack).not.toHaveProperty("headers");
  });

  it("sends enabled false and the query workspace when given", async () => {
    await call("update-alert", { ...target, enabled: false, query_workspace_id: WS });
    expect(sent()[0].body).toEqual({ enabled: false, query_workspace_id: WS });
  });

  it("returns the API's validation message as a readable error", async () => {
    fetchMock.mockReset();
    fetchMock.mockResolvedValueOnce({
      ok: false,
      status: 400,
      text: async () => JSON.stringify({ error: "silence period must be at most one year" }),
      headers: { get: () => null },
    });
    const result = await call("update-alert", { ...target, silence_period: 60, silence_period_unit: "week" });
    expect(result.isError).toBe(true);
    expect(result.content[0].text).toBe("Invalid request (400): the GreyNoise API said: silence period must be at most one year");
  });
});

describe("enable-alert and disable-alert", () => {
  it.each([
    ["disable-alert", false],
    ["enable-alert", true],
  ])("%s sends only the flag to the enabled endpoint", async (tool, enabled) => {
    const result = await call(tool as string, { workspace_id: WS, alert_id: ALERT });
    expect(result.isError).toBeUndefined();
    expect(sent()).toEqual([{ url: `${ALERT_PATH}/enabled`, method: "PATCH", body: { enabled } }]);
  });
});
