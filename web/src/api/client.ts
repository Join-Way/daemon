import type { components } from "./schema";

type Schemas = components["schemas"];
export type AgentSummary = Schemas["AgentSummary"];
export type AgentList = Schemas["AgentList"];
export type CheckOut = Schemas["CheckOut"];
export type CheckList = Schemas["CheckList"];
export type CheckCreate = Schemas["CheckCreate"];
export type AlertOut = Schemas["AlertOut"];
export type AlertList = Schemas["AlertList"];

/** The admin token was rejected; the UI returns to the login screen. */
export class UnauthorizedError extends Error {
  constructor() {
    super("admin token rejected");
    this.name = "UnauthorizedError";
  }
}

/** A request the server refused, with its `detail` message when there is one. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(
  token: string,
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  const resp = await fetch(path, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: "application/json",
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal,
  });
  if (resp.status === 401) throw new UnauthorizedError();
  if (!resp.ok) {
    let message = `${method} ${path} failed: ${resp.status}`;
    try {
      // Every error response is Schemas["Error"]; stay defensive about proxies.
      const data = (await resp.json()) as Partial<Schemas["Error"]>;
      if (typeof data.detail === "string" && data.detail) message = data.detail;
    } catch {
      // keep the generic message
    }
    throw new ApiError(resp.status, message);
  }
  return (resp.status === 204 ? undefined : await resp.json()) as T;
}

export const api = {
  agents: (token: string, signal?: AbortSignal) =>
    request<AgentList>(token, "GET", "/api/v1/agents", undefined, signal),
  deleteAgent: (token: string, id: string) =>
    request<void>(token, "DELETE", `/api/v1/agents/${id}`),
  checks: (token: string, signal?: AbortSignal) =>
    request<CheckList>(token, "GET", "/api/v1/checks", undefined, signal),
  createCheck: (token: string, body: CheckCreate) =>
    request<CheckOut>(token, "POST", "/api/v1/checks", body),
  deleteCheck: (token: string, id: string) =>
    request<void>(token, "DELETE", `/api/v1/checks/${id}`),
  alerts: (token: string, signal?: AbortSignal) =>
    request<AlertList>(token, "GET", "/api/v1/alerts", undefined, signal),
};

/** Kept for the login form: validates a token by listing agents. */
export const fetchAgents = api.agents;
