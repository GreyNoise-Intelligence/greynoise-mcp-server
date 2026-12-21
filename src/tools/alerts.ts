import { z } from "zod";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { GreyNoiseClient } from "../greynoise/client.js";
import { defineTool } from "./define-tool.js";
import {
  alertSchema,
  alertListSchema,
  alertsWrapperSchema,
  testWebhookResponseSchema,
  okSchema,
  deletionResultSchema,
} from "../greynoise/schemas/operational.js";

const wid = z.string().optional().describe("Workspace ID (UUID). Defaults to the workspace the API key is bound to.");
const aid = z.string().describe("Alert ID (UUID)");
const v2 = (id: string) => `v2/workspaces/${encodeURIComponent(id)}/alerts`;

// The enabled endpoint takes only the flag, so a toggle can't rewrite or clear the alert's other fields.
function setAlertEnabled(client: GreyNoiseClient, workspace_id: string, alert_id: string, enabled: boolean) {
  return client.patch(`${v2(workspace_id)}/${encodeURIComponent(alert_id)}/enabled`, alertSchema, { enabled });
}

const recipientFormat = z
  .enum(["default", "slack"])
  .describe("Message format: 'default' (GreyNoise's standard payload) or 'slack' (a Slack message; webhook recipients only)");

const recipientsSchema = z
  .array(
    z.object({
      type: z.enum(["email", "webhook"]).describe("Delivery channel"),
      value: z.string().describe("Email address, or webhook URL"),
      headers: z.record(z.string(), z.string()).optional().describe("Custom headers for webhook delivery"),
      format: recipientFormat.optional(),
    }),
  )
  .min(1)
  .describe("Where to send alert notifications");

const updateRecipientsSchema = z
  .array(
    z.object({
      type: z.enum(["email", "webhook"]).describe("Delivery channel"),
      value: z.string().describe("Email address, or webhook URL"),
      headers: z
        .record(z.string(), z.string())
        .nullable()
        .optional()
        .describe(
          "Custom headers for webhook delivery. Omit to keep the headers already stored for this webhook (matched by type and value); " +
            "alert reads never return headers, so leave them out unless you mean to change them. Give headers to replace them, or null to remove them.",
        ),
      format: recipientFormat.optional().describe(
        "Message format: 'default' (GreyNoise's standard payload) or 'slack' (a Slack message; webhook recipients only). " +
          "Omit to keep the format already stored for this recipient (matched by type and value).",
      ),
    }),
  )
  .min(1)
  .describe(
    "New recipient list, replacing the stored one whole: include every recipient the alert should keep. Omit to keep the current recipients.",
  );

const scheduleSchema = z
  .object({
    type: z.string().describe("Schedule type, e.g. 'daily' or 'weekly'"),
    time_of_day: z.string().optional().describe("Time of day, HH:MM (24h)"),
    day_of_week: z
      .string()
      .optional()
      .describe("Required for 'weekly' schedules, e.g. 'monday'"),
  })
  .describe("When the alert query runs and notifies");

const silenceUnits = ["hour", "day", "week"] as const;
type SilenceUnit = (typeof silenceUnits)[number];

const silenceDescription =
  "The alert is still checked on its schedule, but after an alert is sent, further alerts are skipped for this period. " +
  "Give silence_period and silence_period_unit together. The period must be longer than the schedule's interval and at most one year.";
const silencePeriod = z.number().int().positive().describe(`Silence period length, in silence_period_unit. ${silenceDescription}`);
const silencePeriodUnit = z.enum(silenceUnits).describe("Unit of silence_period: 'hour', 'day' or 'week'");

/**
 * silenceFields returns the silence pair to send, or nothing when neither half was given.
 * Both halves null clears the silence; giving only one half is refused before any request is made.
 */
function silenceFields(
  period: number | null | undefined,
  unit: SilenceUnit | null | undefined,
): { silence_period?: number | null; silence_period_unit?: SilenceUnit | null } {
  if (period === undefined && unit === undefined) return {};
  if (period === null && unit === null) return { silence_period: null, silence_period_unit: null };
  if (period !== undefined && period !== null && unit !== undefined && unit !== null) {
    return { silence_period: period, silence_period_unit: unit };
  }
  throw new Error(
    "silence_period and silence_period_unit must be given together: set both to add or change the silence, or set both to null to remove it.",
  );
}

/** checkRecipientFormats refuses a Slack format on a non-webhook recipient before any request is made. */
function checkRecipientFormats(recipients: { type: string; format?: string }[] | undefined): void {
  const bad = (recipients ?? []).findIndex((r) => r.format === "slack" && r.type !== "webhook");
  if (bad >= 0) throw new Error(`recipients[${bad}]: the 'slack' format is only for webhook recipients.`);
}

const buildBody = (query: string, name: string, schedule: unknown, recipients: unknown, enabled?: boolean, queryWs?: string) => ({
  name,
  enabled,
  query_workspace_id: queryWs,
  parameters: [{ type: "query", value: query }],
  schedule,
  recipients,
});

export function registerAlertTools(server: McpServer, apiBase: string, apiKeyGetter: () => string) {
  defineTool(server, apiBase, apiKeyGetter, {
    name: "create-alert",
    title: "Create Alert",
    description:
      "Create a scheduled alert that runs a GNQL query and notifies recipients (email/webhook) when it matches. " +
      "Optionally set a silence period: the alert is still checked on its schedule, but after an alert is sent, further alerts are skipped for the period. " +
      "Requires a plan entitled to alerts.",
    inputSchema: {
      workspace_id: wid,
      name: z.string().describe("Alert name"),
      query: z.string().describe("GNQL query the alert monitors"),
      schedule: scheduleSchema,
      recipients: recipientsSchema,
      enabled: z.boolean().optional().describe("Whether the alert is active (default: true)"),
      query_workspace_id: z.string().optional().describe("Workspace to run the query against, if different"),
      silence_period: silencePeriod.optional(),
      silence_period_unit: silencePeriodUnit.optional(),
    },
    outputSchema: alertSchema,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false },
    handler: async (
      { workspace_id, name, query, schedule, recipients, enabled, query_workspace_id, silence_period, silence_period_unit },
      { client },
    ) => {
      const silence = silenceFields(silence_period, silence_period_unit);
      checkRecipientFormats(recipients);
      const ws = workspace_id ?? (await client.workspaceId());
      const data = await client.post(v2(ws), alertSchema, {
        ...buildBody(query, name, schedule, recipients, enabled, query_workspace_id),
        ...silence,
      });
      return { text: `Created alert "${data.name ?? data.id}" (id: ${data.id}).`, structured: data };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "list-alerts",
    title: "List Alerts",
    description: "List the alerts configured in a workspace.",
    inputSchema: { workspace_id: wid },
    outputSchema: alertsWrapperSchema,
    handler: async ({ workspace_id }, { client }) => {
      const ws = workspace_id ?? (await client.workspaceId());
      const alerts = await client.get(v2(ws), alertListSchema);
      return { text: `${alerts.length} alert(s) configured.`, structured: { alerts } };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "get-alert",
    title: "Get Alert",
    description: "Retrieve a single alert's configuration by ID.",
    inputSchema: { workspace_id: wid, alert_id: aid },
    outputSchema: alertSchema,
    handler: async ({ workspace_id, alert_id }, { client }) => {
      const ws = workspace_id ?? (await client.workspaceId());
      const data = await client.get(`${v2(ws)}/${encodeURIComponent(alert_id)}`, alertSchema);
      return { text: `Alert "${data.name ?? data.id}" — enabled: ${data.enabled ?? "?"}.`, structured: data };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "update-alert",
    title: "Update Alert",
    description:
      "Change an alert's name, query, schedule, recipients, enabled state or silence period. Only the fields you give are changed; " +
      "every field you leave out keeps its current value. A schedule or recipient list you give replaces the stored one whole. " +
      "Silence period: the alert is still checked on its schedule, but after an alert is sent, further alerts are skipped for the period; " +
      "set silence_period and silence_period_unit together to add or change it, or set both to null to remove it.",
    inputSchema: {
      workspace_id: wid,
      alert_id: aid,
      name: z.string().optional().describe("New alert name. Omit to keep the current name."),
      query: z.string().optional().describe("New GNQL query the alert monitors. Omit to keep the current query."),
      schedule: scheduleSchema
        .optional()
        .describe(
          "New schedule, replacing the stored one whole: include time_of_day and day_of_week if the alert should keep them. Omit to keep the current schedule.",
        ),
      recipients: updateRecipientsSchema.optional(),
      enabled: z.boolean().optional().describe("Whether the alert is active. Omit to keep the current state."),
      query_workspace_id: z
        .string()
        .optional()
        .describe("Workspace to run the query against, if different. Omit to keep the current one."),
      silence_period: silencePeriod
        .nullable()
        .optional()
        .describe(`Silence period length, in silence_period_unit. ${silenceDescription} Omit both to keep the current silence; set both to null to remove it.`),
      silence_period_unit: silencePeriodUnit
        .nullable()
        .optional()
        .describe("Unit of silence_period: 'hour', 'day' or 'week'. Set to null, with silence_period null, to remove the silence."),
    },
    outputSchema: alertSchema,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
    handler: async (
      {
        workspace_id,
        alert_id,
        name,
        query,
        schedule,
        recipients,
        enabled,
        query_workspace_id,
        silence_period,
        silence_period_unit,
      },
      { client },
    ) => {
      checkRecipientFormats(recipients);
      // A partial update: send only what the caller gave, so the API keeps every other field.
      const body: Record<string, unknown> = {
        ...(name !== undefined && { name }),
        ...(enabled !== undefined && { enabled }),
        ...(query_workspace_id !== undefined && { query_workspace_id }),
        ...(query !== undefined && { parameters: [{ type: "query", value: query }] }),
        ...(schedule !== undefined && { schedule }),
        ...(recipients !== undefined && { recipients }),
        ...silenceFields(silence_period, silence_period_unit),
      };
      if (Object.keys(body).length === 0) {
        throw new Error("Nothing to update: give at least one field to change.");
      }
      const ws = workspace_id ?? (await client.workspaceId());
      const data = await client.patch(`${v2(ws)}/${encodeURIComponent(alert_id)}`, alertSchema, body);
      // Name the fields as the caller gave them: the query travels as "parameters", the silence as a pair.
      const changed = [
        ...new Set(Object.keys(body).map((k) => (k === "parameters" ? "query" : k.startsWith("silence_") ? "silence period" : k))),
      ];
      return { text: `Updated alert "${data.name ?? data.id}" (changed: ${changed.join(", ")}).`, structured: data };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "delete-alert",
    title: "Delete Alert",
    description: "Permanently delete an alert. This cannot be undone.",
    inputSchema: { workspace_id: wid, alert_id: aid },
    outputSchema: deletionResultSchema,
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: true },
    handler: async ({ workspace_id, alert_id }, { client }) => {
      const ws = workspace_id ?? (await client.workspaceId());
      await client.del(`${v2(ws)}/${encodeURIComponent(alert_id)}`, okSchema);
      return { text: `Deleted alert ${alert_id}.`, structured: { id: alert_id, deleted: true } };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "enable-alert",
    title: "Enable Alert",
    description: "Enable (resume) a previously disabled alert.",
    inputSchema: { workspace_id: wid, alert_id: aid },
    outputSchema: alertSchema,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
    handler: async ({ workspace_id, alert_id }, { client }) => {
      const ws = workspace_id ?? (await client.workspaceId());
      const data = await setAlertEnabled(client, ws, alert_id, true);
      return { text: `Enabled alert ${alert_id}.`, structured: data };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "disable-alert",
    title: "Disable Alert",
    description: "Disable (pause) an alert without deleting it.",
    inputSchema: { workspace_id: wid, alert_id: aid },
    outputSchema: alertSchema,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
    handler: async ({ workspace_id, alert_id }, { client }) => {
      const ws = workspace_id ?? (await client.workspaceId());
      const data = await setAlertEnabled(client, ws, alert_id, false);
      return { text: `Disabled alert ${alert_id}.`, structured: data };
    },
  });

  defineTool(server, apiBase, apiKeyGetter, {
    name: "test-alert-webhook",
    title: "Test Alert Webhook",
    description: "Send a test payload to a webhook URL to verify delivery before wiring it to an alert.",
    inputSchema: {
      workspace_id: wid,
      url: z.string().describe("Webhook URL to test"),
      headers: z.record(z.string(), z.string()).optional().describe("Custom headers to send"),
      type: z.string().optional().describe("Webhook type, if applicable"),
    },
    outputSchema: testWebhookResponseSchema,
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true },
    handler: async ({ workspace_id, url, headers, type }, { client }) => {
      const ws = workspace_id ?? (await client.workspaceId());
      const data = await client.post(`${v2(ws)}/test-webhook`, testWebhookResponseSchema, {
        url,
        headers,
        type,
      });
      return { text: `Webhook test ${data.success ? "succeeded" : "failed"} (status ${data.status_code ?? "?"}).`, structured: data };
    },
  });
}
