import type { components } from "./schema";

export type AgentSummary = components["schemas"]["AgentSummary"];
export type AgentList = components["schemas"]["AgentList"];

/** The admin token was rejected; the UI returns to the login screen. */
export class UnauthorizedError extends Error {
  constructor() {
    super("admin token rejected");
    this.name = "UnauthorizedError";
  }
}

export async function fetchAgents(token: string, signal?: AbortSignal): Promise<AgentList> {
  const resp = await fetch("/api/v1/agents", {
    headers: { Authorization: `Bearer ${token}`, Accept: "application/json" },
    signal,
  });
  if (resp.status === 401) throw new UnauthorizedError();
  if (!resp.ok) throw new Error(`GET /api/v1/agents failed: ${resp.status}`);
  return (await resp.json()) as AgentList;
}
