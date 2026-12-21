import { describe, expect, it } from "@jest/globals";
import { toUserMessage } from "./tool-errors.js";
import { GreyNoiseApiError } from "../greynoise/errors.js";

describe("toUserMessage", () => {
  it("maps 403 to an entitlement message, not a raw error", () => {
    const msg = toUserMessage(new GreyNoiseApiError(403, "v3/workspaces/x/blocklists", "403 forbidden"));
    expect(msg).toContain("Not entitled (403)");
    expect(msg).toContain("plan");
  });

  it("maps 401 to an authentication message", () => {
    const msg = toUserMessage(new GreyNoiseApiError(401, "v3/ip/1.2.3.4", "401"));
    expect(msg).toContain("Authentication failed (401)");
  });

  it("maps 429 to a rate-limit message", () => {
    expect(toUserMessage(new GreyNoiseApiError(429, "v3/gnql", "429"))).toContain("Rate limited (429)");
  });

  it("passes the API's 429 message through, so a quota's reset date is not lost", () => {
    const body = JSON.stringify({ error: "We love that you love GreyNoise! Your searches will reset on October 15." });
    const msg = toUserMessage(new GreyNoiseApiError(429, "v3/ip/8.8.8.8", `429 ${body}`));
    expect(msg).toContain("Rate limited (429)");
    expect(msg).toContain("Your searches will reset on October 15.");
    expect(msg).not.toContain("Wait a moment");
  });

  it("passes a plain-text 429 body through", () => {
    const msg = toUserMessage(new GreyNoiseApiError(429, "v3/gnql", "429 slow down"));
    expect(msg).toContain("slow down");
  });

  it("passes a 400's validation message through as a readable error", () => {
    const body = JSON.stringify({ error: "silence period must be longer than the schedule interval" });
    const msg = toUserMessage(new GreyNoiseApiError(400, "v2/workspaces/w/alerts/a", `400 ${body}`));
    expect(msg).toBe("Invalid request (400): the GreyNoise API said: silence period must be longer than the schedule interval");
  });

  it("passes a 422's message field through", () => {
    const body = JSON.stringify({ message: "silence period must be at most one year" });
    const msg = toUserMessage(new GreyNoiseApiError(422, "v2/workspaces/w/alerts", `422 ${body}`));
    expect(msg).toBe("Invalid request (422): the GreyNoise API said: silence period must be at most one year");
  });

  it("says a 400 with no body was rejected", () => {
    expect(toUserMessage(new GreyNoiseApiError(400, "v2/workspaces/w/alerts", "400"))).toBe(
      "Invalid request (400): the GreyNoise API rejected the request.",
    );
  });

  it("falls back to a generic message for non-API errors", () => {
    expect(toUserMessage(new Error("boom"))).toBe("Error: boom");
  });
});
