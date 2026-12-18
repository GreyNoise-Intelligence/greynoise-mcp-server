import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import {
  registerGetTagListTool,
  registerSearchTagsTool,
  registerGetTagDetailsTool,
  registerGetTagActivityTool,
  registerAnalyzeTagsActivityTool,
  registerGetTrendingVulnerabilitiesTool,
  registerLookupIPContextTool,
  registerQuickCheckIPTool,
  registerMultiIPCheckTool,
  registerGnqlStatsTool,
  registerGnqlQueryTool,
  registerGnqlMetadataQueryTool,
  registerGnqlTimeseriesTool,
  registerGnqlTimeseriesStatsTool,
  registerGetCVEDetailsTool,
  registerGetSessionTool,
  registerGetSessionPcapTool,
  registerExportSessionsPcapTool,
} from "./index.js";
import { registerBlocklistTools } from "./blocklists.js";
import { registerAlertTools } from "./alerts.js";
import { registerSessionSearchTools } from "./sessions-search.js";
import { registerCallbackTools } from "./callback.js";
import { registerBsiTools } from "./bsi.js";

// fileTools: tools that save a file on the machine running the server, useless to a remote client.
export function registerAllTools(
  server: McpServer,
  apiBase: string,
  apiKeyGetter: () => string,
  { fileTools = true }: { fileTools?: boolean } = {},
): void {
  registerGetTagListTool(server, apiBase, apiKeyGetter);
  registerSearchTagsTool(server, apiBase, apiKeyGetter);
  registerGetTagDetailsTool(server, apiBase, apiKeyGetter);
  registerGetTagActivityTool(server, apiBase, apiKeyGetter);
  registerAnalyzeTagsActivityTool(server, apiBase, apiKeyGetter);
  registerGetTrendingVulnerabilitiesTool(server, apiBase, apiKeyGetter);
  registerLookupIPContextTool(server, apiBase, apiKeyGetter);
  registerQuickCheckIPTool(server, apiBase, apiKeyGetter);
  registerMultiIPCheckTool(server, apiBase, apiKeyGetter);
  registerGnqlStatsTool(server, apiBase, apiKeyGetter);
  registerGnqlQueryTool(server, apiBase, apiKeyGetter);
  registerGnqlMetadataQueryTool(server, apiBase, apiKeyGetter);
  registerGnqlTimeseriesTool(server, apiBase, apiKeyGetter);
  registerGnqlTimeseriesStatsTool(server, apiBase, apiKeyGetter);
  registerGetCVEDetailsTool(server, apiBase, apiKeyGetter);
  registerGetSessionTool(server, apiBase, apiKeyGetter);
  if (fileTools) {
    registerGetSessionPcapTool(server, apiBase, apiKeyGetter);
    registerExportSessionsPcapTool(server, apiBase, apiKeyGetter);
  }

  registerSessionSearchTools(server, apiBase, apiKeyGetter, { fileTools });
  registerCallbackTools(server, apiBase, apiKeyGetter);
  registerBsiTools(server, apiBase, apiKeyGetter);
  registerBlocklistTools(server, apiBase, apiKeyGetter);
  registerAlertTools(server, apiBase, apiKeyGetter);
}
