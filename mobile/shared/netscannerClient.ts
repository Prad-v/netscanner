/**
 * Shared API client for iOS/Android companions (React Native / Expo).
 * Talks to the home scanner-agent — does not perform on-device LAN scans.
 *
 * Auth: bootstrap once with the agent API token, then use JWT Bearer access
 * tokens (auto-refresh on 401).
 */

export type Overview = {
  device_count: number;
  online_count: number;
  unknown_count: number;
  open_findings: number;
  high_risk_exposures: number;
  subnet: string | null;
  subnets?: string[];
  local_ip?: string | null;
  scan_mode?: string;
  scanning_enabled: boolean;
  firewall_provider: string;
  last_scan_at?: string | null;
  last_scan_source?: string | null;
  last_scan_count?: number;
  wifi_ssid?: string | null;
  wifi_security?: string | null;
  wifi_band?: string | null;
  wifi_channel?: number | null;
  wifi_source?: string | null;
  wireless_count?: number;
  wired_count?: number;
  unknown_wireless_count?: number;
  wan_up?: boolean | null;
  wan_latency_ms?: number | null;
  dns_ok?: boolean | null;
  high_anomaly_count?: number;
  ids_open_findings?: number;
};

export type Device = {
  id: number;
  mac: string;
  ip: string;
  hostname: string | null;
  display_name?: string | null;
  owner?: string | null;
  vendor: string | null;
  brand?: string | null;
  model?: string | null;
  device_type?: string | null;
  os_guess?: string | null;
  is_known: boolean;
  is_trusted: boolean;
  notes: string | null;
  first_seen: string;
  last_seen: string;
  online: boolean;
  risk_score: number;
  anomaly_score?: number;
  baseline_ports_json?: string | null;
  baseline_captured_at?: string | null;
  link_type?: string | null;
  wifi_ssid?: string | null;
  wifi_ap?: string | null;
  wifi_signal?: number | null;
  wifi_channel?: number | null;
  wifi_band?: string | null;
};

export type IdsSignal = {
  kind: string;
  severity: string;
  title: string;
  detail: string;
  device_id?: number | null;
  recommended_action?: string | null;
};

export type IdsStatus = {
  signals: IdsSignal[];
  arp_neighbors: number;
  baselines_captured: number;
  high_anomaly_devices: number;
};

export type WifiStatus = {
  ssid?: string | null;
  bssid?: string | null;
  security?: string | null;
  channel?: number | null;
  band?: string | null;
  signal_dbm?: number | null;
  signal_pct?: number | null;
  link?: string | null;
  iface?: string | null;
  source: string;
  detail?: string | null;
};

export type AccessPoint = {
  id: number;
  ap_id: string;
  name?: string | null;
  mac?: string | null;
  model?: string | null;
  ip?: string | null;
  adopted?: boolean | null;
  state?: string | null;
  clients?: number | null;
  radios?: Record<string, unknown>[] | null;
  source: string;
  first_seen?: string | null;
  last_seen?: string | null;
};

export type WifiSignalPoint = {
  sampled_at: string;
  signal?: number | null;
  ssid?: string | null;
  ap?: string | null;
  channel?: number | null;
  band?: string | null;
};

export type Finding = {
  id: number;
  device_id: number | null;
  title: string;
  detail: string;
  severity: string;
  recommended_action: string | null;
  status: string;
  created_at: string;
  updated_at: string;
};

export type Event = {
  id: number;
  device_id: number | null;
  event_type: string;
  message: string;
  severity: string;
  created_at: string;
};

export type TokenPair = {
  access_token: string;
  refresh_token: string;
  token_type: string;
  expires_in: number;
  refresh_expires_in: number;
};

export type SessionTokens = {
  accessToken: string;
  refreshToken: string;
};

export type ConnectivityReport = {
  agentReachable: boolean;
  agentVersion: string | null;
  authOk: boolean;
  jwtEnabled: boolean | null;
  latencyMs: number | null;
  detail: string;
  checkedAt: string;
  isHealthy: boolean;
};

type AuthMode = "jwt" | "api_token";

export class NetScannerClient {
  private accessToken: string | null = null;
  private refreshToken: string | null = null;
  private mode: AuthMode = "api_token";
  private refreshing: Promise<void> | null = null;

  constructor(
    private baseUrl: string,
    /** Long-lived agent token OR a JWT access token depending on mode. */
    private bootstrapToken: string,
    session?: SessionTokens | null,
  ) {
    if (session?.accessToken && session?.refreshToken) {
      this.accessToken = session.accessToken;
      this.refreshToken = session.refreshToken;
      this.mode = "jwt";
    }
  }

  get session(): SessionTokens | null {
    if (this.accessToken && this.refreshToken) {
      return { accessToken: this.accessToken, refreshToken: this.refreshToken };
    }
    return null;
  }

  /**
   * Probe real backend connectivity:
   * 1) GET /health (agent up)
   * 2) GET /api/v1/auth/health (JWT config)
   * 3) Authenticated /api/v1/health-auth (credentials work)
   */
  async testConnectivity(): Promise<ConnectivityReport> {
    const started = Date.now();
    const checkedAt = new Date().toISOString();
    let agentVersion: string | null = null;
    let jwtEnabled: boolean | null = null;

    try {
      const healthRes = await fetch(`${this.root}/health`, { method: "GET" });
      const latencyMs = Date.now() - started;
      if (!healthRes.ok) {
        return {
          agentReachable: false,
          agentVersion: null,
          authOk: false,
          jwtEnabled: null,
          latencyMs,
          detail: `Agent /health failed (${healthRes.status})`,
          checkedAt,
          isHealthy: false,
        };
      }
      try {
        const body = (await healthRes.json()) as { version?: string; status?: string };
        agentVersion = body.version ?? null;
      } catch {
        /* ignore */
      }

      try {
        const authHealth = await fetch(`${this.root}/api/v1/auth/health`);
        if (authHealth.ok) {
          const ah = (await authHealth.json()) as { jwt_enabled?: boolean };
          jwtEnabled = Boolean(ah.jwt_enabled);
        }
      } catch {
        /* optional */
      }

      try {
        if (this.mode !== "jwt" || !this.accessToken) {
          await this.loginWithApiToken({ clientId: "mobile-connectivity" });
        }
        await this.request<{ status: string }>("/health-auth");
        const ms = Date.now() - started;
        let detail = `Connected · ${ms} ms`;
        if (agentVersion) detail += ` · v${agentVersion}`;
        return {
          agentReachable: true,
          agentVersion,
          authOk: true,
          jwtEnabled,
          latencyMs: ms,
          detail,
          checkedAt,
          isHealthy: true,
        };
      } catch (err) {
        return {
          agentReachable: true,
          agentVersion,
          authOk: false,
          jwtEnabled,
          latencyMs: Date.now() - started,
          detail: `Agent reachable but auth failed: ${String((err as Error).message || err)}`,
          checkedAt,
          isHealthy: false,
        };
      }
    } catch (err) {
      return {
        agentReachable: false,
        agentVersion: null,
        authOk: false,
        jwtEnabled: null,
        latencyMs: Date.now() - started,
        detail: `Cannot reach agent: ${String((err as Error).message || err)}`,
        checkedAt,
        isHealthy: false,
      };
    }
  }

  /** Exchange agent API token for JWT access + refresh (call once at login). */
  async loginWithApiToken(opts?: {
    clientId?: string;
    deviceName?: string;
    subject?: string;
  }): Promise<TokenPair> {
    const headers = new Headers({
      "Content-Type": "application/json",
      "X-API-Token": this.bootstrapToken,
    });
    const res = await fetch(`${this.root}/api/v1/auth/token`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        client_id: opts?.clientId ?? "mobile",
        device_name: opts?.deviceName ?? undefined,
        subject: opts?.subject ?? "companion",
      }),
    });
    if (!res.ok) {
      throw new Error(`${res.status} ${await res.text()}`);
    }
    const pair = (await res.json()) as TokenPair;
    this.accessToken = pair.access_token;
    this.refreshToken = pair.refresh_token;
    this.mode = "jwt";
    return pair;
  }

  private get root() {
    return this.baseUrl.replace(/\/$/, "");
  }

  private async refreshSession(): Promise<void> {
    if (!this.refreshToken) {
      throw new Error("No refresh token");
    }
    const res = await fetch(`${this.root}/api/v1/auth/refresh`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refresh_token: this.refreshToken }),
    });
    if (!res.ok) {
      this.accessToken = null;
      this.refreshToken = null;
      this.mode = "api_token";
      throw new Error(`${res.status} ${await res.text()}`);
    }
    const pair = (await res.json()) as TokenPair;
    this.accessToken = pair.access_token;
    this.refreshToken = pair.refresh_token;
    this.mode = "jwt";
  }

  private async request<T>(path: string, init: RequestInit = {}, retried = false): Promise<T> {
    const headers = new Headers(init.headers || {});
    headers.set("Content-Type", "application/json");
    if (this.mode === "jwt" && this.accessToken) {
      headers.set("Authorization", `Bearer ${this.accessToken}`);
    } else {
      headers.set("X-API-Token", this.bootstrapToken);
    }

    const res = await fetch(`${this.root}/api/v1${path}`, {
      ...init,
      headers,
    });

    if (res.status === 401 && this.mode === "jwt" && this.refreshToken && !retried) {
      if (!this.refreshing) {
        this.refreshing = this.refreshSession().finally(() => {
          this.refreshing = null;
        });
      }
      await this.refreshing;
      return this.request<T>(path, init, true);
    }

    if (!res.ok) {
      throw new Error(`${res.status} ${await res.text()}`);
    }
    if (res.status === 204) return undefined as T;
    return res.json() as Promise<T>;
  }

  overview() {
    return this.request<Overview>("/overview");
  }

  devices() {
    return this.request<Device[]>("/devices");
  }

  findings() {
    return this.request<Finding[]>("/findings");
  }

  events(limit = 40) {
    return this.request<Event[]>(`/events?limit=${limit}`);
  }

  trustDevice(id: number, trusted = true) {
    return this.request<Device>(`/devices/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ is_trusted: trusted, is_known: true }),
    });
  }

  disposition(id: number, action: "trust" | "guest" | "block", confirm = true) {
    return this.request<{ device: Device; action: string; message: string }>(
      `/devices/${id}/disposition`,
      {
        method: "POST",
        body: JSON.stringify({ action, confirm, reason: "Companion disposition" }),
      },
    );
  }

  healthReport() {
    return this.request<{ summary: string; markdown: string }>("/reports/health");
  }

  timeline(days = 7) {
    return this.request<
      { kind: string; title: string; detail: string; created_at: string; device_id?: number }[]
    >(`/timeline?days=${days}`);
  }

  registerPush(platform: string, token: string, label?: string) {
    return this.request("/push/register", {
      method: "POST",
      body: JSON.stringify({ platform, token, label }),
    });
  }

  renameDevice(id: number, displayName: string) {
    return this.request<Device>(`/devices/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ display_name: displayName, is_known: true }),
    });
  }

  blockIp(deviceId: number, ip: string, reason: string) {
    return this.request("/firewall/actions", {
      method: "POST",
      body: JSON.stringify({
        action: "block_ip",
        device_id: deviceId,
        target: ip,
        reason,
        confirm: true,
      }),
    });
  }

  pauseMac(deviceId: number, mac: string, reason: string) {
    return this.request("/firewall/actions", {
      method: "POST",
      body: JSON.stringify({
        action: "pause_mac",
        device_id: deviceId,
        target: mac,
        reason,
        confirm: true,
      }),
    });
  }

  confirmConsent(subnet?: string) {
    return this.request("/consent", {
      method: "POST",
      body: JSON.stringify({
        own_network_confirmed: true,
        subnet_scope: subnet ?? null,
      }),
    });
  }

  exposures() {
    return this.request("/exposures");
  }

  wifiChecklist() {
    return this.request("/wifi/checklist");
  }

  wifiStatus(): Promise<WifiStatus> {
    return this.request("/wifi/status");
  }

  wifiAccessPoints(refresh = false): Promise<AccessPoint[]> {
    return this.request(`/wifi/access-points?refresh=${refresh ? "true" : "false"}`);
  }

  deviceSignal(id: number, hours = 48): Promise<WifiSignalPoint[]> {
    return this.request(`/devices/${id}/signal?hours=${hours}`);
  }

  scans(limit = 40) {
    return this.request(`/scans?limit=${limit}`);
  }

  settings() {
    return this.request("/settings");
  }

  runDiscovery() {
    return this.request("/scans/discovery", { method: "POST", body: "{}" });
  }

  runEnrich() {
    return this.request("/scans/enrich", { method: "POST", body: "{}" });
  }

  runExposure() {
    return this.request("/scans/exposure", { method: "POST", body: "{}" });
  }

  idsStatus() {
    return this.request<IdsStatus>("/ids/status");
  }

  captureBaselines() {
    return this.request<{ captured: number; message: string }>("/ids/baseline", {
      method: "POST",
      body: "{}",
    });
  }

  deviceDetail(id: number) {
    return this.request(`/devices/${id}/detail`);
  }

  ackFinding(id: number) {
    return this.request(`/findings/${id}`, {
      method: "PATCH",
      body: JSON.stringify({ status: "acked" }),
    });
  }
}

export function deviceLabel(d: Pick<Device, "display_name" | "hostname" | "ip">): string {
  return d.display_name || d.hostname || d.ip;
}
