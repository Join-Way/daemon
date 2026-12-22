import type { components, paths } from "./schema";

type Schemas = components["schemas"];
export type AgentSummary = Schemas["AgentSummary"];
export type AgentList = Schemas["AgentList"];
export type CheckOut = Schemas["CheckOut"];
export type CheckList = Schemas["CheckList"];
export type CheckCreate = Schemas["CheckCreate"];
export type AlertOut = Schemas["AlertOut"];
export type AlertList = Schemas["AlertList"];
export type AgentDetail = Schemas["AgentDetail"];
export type AgentPorts = Schemas["AgentPorts"];
export type ListeningPort = Schemas["ListeningPort"];
export type ListeningPortOut = Schemas["ListeningPortOut"];
export type PortProtocol = Schemas["PortProtocol"];
export type PortScope = Schemas["PortScope"];
export type UpdateStatus = Schemas["UpdateStatus"];
export type PackageUpdateOut = Schemas["PackageUpdateOut"];
export type PackageList = Schemas["PackageList"];
export type Vulnerability = Schemas["Vulnerability"];
export type VulnerabilityList = Schemas["VulnerabilityList"];
export type VulnerabilityFindings = Schemas["VulnerabilityFindings"];
export type FindingFilter = NonNullable<
  NonNullable<
    paths["/api/v1/agents/{agent_id}/vulnerability-findings"]["get"]["parameters"]["query"]
  >["filter"]
>;
export type VulnerabilitySummary = Schemas["VulnerabilitySummary"];
export type VulnerablePackage = Schemas["VulnerablePackage"];
export type InventoryEvent = Schemas["InventoryEvent"];
export type InventoryEventList = Schemas["InventoryEventList"];
export type MetricSeries = Schemas["MetricSeries"];
export type MetricPoint = Schemas["MetricPoint"];
export type SparklineList = Schemas["SparklineList"];
export type SparklinePoint = Schemas["SparklinePoint"];
export type MetricRange = NonNullable<
  NonNullable<paths["/api/v1/agents/{agent_id}/metrics"]["get"]["parameters"]["query"]>["range"]
>;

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
  agent: (token: string, id: string, signal?: AbortSignal) =>
    request<AgentDetail>(token, "GET", `/api/v1/agents/${id}`, undefined, signal),
  agentPorts: (token: string, id: string, signal?: AbortSignal) =>
    request<AgentPorts>(token, "GET", `/api/v1/agents/${id}/ports`, undefined, signal),
  acceptPort: (token: string, id: string, port: ListeningPort) =>
    request<void>(token, "POST", `/api/v1/agents/${id}/ports/accept`, port),
  agentPackages: (token: string, id: string, signal?: AbortSignal) =>
    request<PackageList>(token, "GET", `/api/v1/agents/${id}/packages`, undefined, signal),
  agentVulnerabilities: (token: string, id: string, signal?: AbortSignal) =>
    request<VulnerabilityList>(
      token,
      "GET",
      `/api/v1/agents/${id}/vulnerabilities`,
      undefined,
      signal,
    ),
  agentFindings: (
    token: string,
    id: string,
    page: { source_name: string; filter: FindingFilter; limit: number; offset: number },
    signal?: AbortSignal,
  ) => {
    const query = new URLSearchParams({
      source_name: page.source_name,
      filter: page.filter,
      limit: String(page.limit),
      offset: String(page.offset),
    });
    return request<VulnerabilityFindings>(
      token,
      "GET",
      `/api/v1/agents/${id}/vulnerability-findings?${query}`,
      undefined,
      signal,
    );
  },
  agentEvents: (token: string, id: string, signal?: AbortSignal) =>
    request<InventoryEventList>(
      token,
      "GET",
      `/api/v1/agents/${id}/inventory-events?limit=200`,
      undefined,
      signal,
    ),
  agentMetrics: (token: string, id: string, range: MetricRange, signal?: AbortSignal) =>
    request<MetricSeries>(
      token,
      "GET",
      `/api/v1/agents/${id}/metrics?range=${range}`,
      undefined,
      signal,
    ),
  sparklines: (token: string, signal?: AbortSignal) =>
    request<SparklineList>(token, "GET", "/api/v1/agents/sparklines?range=24h", undefined, signal),
  deleteAgent: (token: string, id: string) =>
    request<void>(token, "DELETE", `/api/v1/agents/${id}`),
  checks: (token: string, signal?: AbortSignal) =>
    request<CheckList>(token, "GET", "/api/v1/checks", undefined, signal),
  createCheck: (token: string, body: CheckCreate) =>
    request<CheckOut>(token, "POST", "/api/v1/checks", body),
  deleteCheck: (token: string, id: string) =>
    request<void>(token, "DELETE", `/api/v1/checks/${id}`),
  alerts: (token: string, openOnly = true, signal?: AbortSignal) =>
    request<AlertList>(token, "GET", `/api/v1/alerts?open_only=${openOnly}`, undefined, signal),
};

/** Kept for the login form: validates a token by listing agents. */
export const fetchAgents = api.agents;
