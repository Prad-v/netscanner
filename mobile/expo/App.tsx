import AsyncStorage from "@react-native-async-storage/async-storage";
import { StatusBar } from "expo-status-bar";
import { useCallback, useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Alert,
  FlatList,
  Pressable,
  RefreshControl,
  SafeAreaView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import {
  ConnectivityReport,
  Device,
  Event,
  Finding,
  IdsSignal,
  IdsStatus,
  NetScannerClient,
  Overview,
  SessionTokens,
  deviceLabel,
} from "../shared/netscannerClient";

const DEFAULT_URL = process.env.EXPO_PUBLIC_NETSCANNER_URL || "";
const DEFAULT_TOKEN = process.env.EXPO_PUBLIC_NETSCANNER_TOKEN || "";
const CACHE_KEY = "netscanner.companion.cache.v1";
const CREDS_KEY = "netscanner.companion.creds.v1";
const SESSION_KEY = "netscanner.companion.session.v1";

type Tab = "devices" | "findings" | "events" | "home" | "health" | "timeline" | "ids";

type CacheBlob = {
  overview: Overview | null;
  devices: Device[];
  findings: Finding[];
  events: Event[];
  savedAt: string;
};

export default function App() {
  const [url, setUrl] = useState(DEFAULT_URL);
  const [token, setToken] = useState(DEFAULT_TOKEN);
  const [session, setSession] = useState<SessionTokens | null>(null);
  const [ready, setReady] = useState(false);
  const [tab, setTab] = useState<Tab>("home");
  const [loading, setLoading] = useState(false);
  const [testing, setTesting] = useState(false);
  const [error, setError] = useState("");
  const [offline, setOffline] = useState(false);
  const [connectivity, setConnectivity] = useState<ConnectivityReport | null>(null);
  const [overview, setOverview] = useState<Overview | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [events, setEvents] = useState<Event[]>([]);
  const [healthSummary, setHealthSummary] = useState("");
  const [healthMarkdown, setHealthMarkdown] = useState("");
  const [timeline, setTimeline] = useState<
    { kind: string; title: string; detail: string; created_at: string; device_id?: number }[]
  >([]);
  const [idsStatus, setIdsStatus] = useState<IdsStatus | null>(null);
  const [idsSignals, setIdsSignals] = useState<IdsSignal[]>([]);
  const [idsBusy, setIdsBusy] = useState(false);
  const [query, setQuery] = useState("");
  const [deviceFilter, setDeviceFilter] = useState<"all" | "anomaly">("all");

  const client = useMemo(() => {
    if (!url.trim() || !token.trim()) return null;
    return new NetScannerClient(url.trim(), token.trim(), session);
  }, [url, token, session]);

  const persist = useCallback(async (blob: CacheBlob) => {
    try {
      await AsyncStorage.setItem(CACHE_KEY, JSON.stringify(blob));
    } catch {
      /* ignore */
    }
  }, []);

  const persistSession = useCallback(async (tokens: SessionTokens | null) => {
    setSession(tokens);
    try {
      if (tokens) {
        await AsyncStorage.setItem(SESSION_KEY, JSON.stringify(tokens));
      } else {
        await AsyncStorage.removeItem(SESSION_KEY);
      }
    } catch {
      /* ignore */
    }
  }, []);

  const loadCache = useCallback(async () => {
    try {
      const raw = await AsyncStorage.getItem(CACHE_KEY);
      if (!raw) return;
      const blob = JSON.parse(raw) as CacheBlob;
      setOverview(blob.overview);
      setDevices(blob.devices || []);
      setFindings(blob.findings || []);
      setEvents(blob.events || []);
      setOffline(true);
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    (async () => {
      await loadCache();
      try {
        const credsRaw = await AsyncStorage.getItem(CREDS_KEY);
        const sessionRaw = await AsyncStorage.getItem(SESSION_KEY);
        if (credsRaw) {
          const creds = JSON.parse(credsRaw) as { url: string; token: string };
          if (creds.url && creds.token) {
            setUrl(creds.url);
            setToken(creds.token);
            if (sessionRaw) {
              setSession(JSON.parse(sessionRaw) as SessionTokens);
            }
            setReady(true);
            return;
          }
        }
        if (DEFAULT_URL && DEFAULT_TOKEN) {
          setReady(true);
        }
      } catch {
        /* ignore */
      }
    })();
  }, [loadCache]);

  const ensureJwt = useCallback(
    async (c: NetScannerClient) => {
      if (c.session) return;
      const pair = await c.loginWithApiToken({
        clientId: "expo",
        deviceName: "NetScanner Companion",
      });
      await persistSession({
        accessToken: pair.access_token,
        refreshToken: pair.refresh_token,
      });
    },
    [persistSession],
  );

  const testConnection = useCallback(async () => {
    if (!client) return;
    setTesting(true);
    setError("");
    try {
      const report = await client.testConnectivity();
      setConnectivity(report);
      const nextSession = client.session;
      if (nextSession) await persistSession(nextSession);
      if (!report.isHealthy) setError(report.detail);
    } catch (err) {
      setError(String((err as Error).message || err));
    } finally {
      setTesting(false);
    }
  }, [client, persistSession]);

  const reload = useCallback(async () => {
    if (!client) return;
    setLoading(true);
    setError("");
    try {
      const report = await client.testConnectivity();
      setConnectivity(report);
      if (!report.isHealthy) {
        setError(report.detail);
        setOffline(true);
        return;
      }
      await ensureJwt(client);
      const [o, d, f, e] = await Promise.all([
        client.overview(),
        client.devices(),
        client.findings(),
        client.events(50),
      ]);
      const nextSession = client.session;
      if (nextSession) {
        await persistSession(nextSession);
      }
      setOverview(o);
      setDevices(d);
      setFindings(f.filter((x) => x.status === "open"));
      setEvents(e);
      setOffline(false);
      await persist({
        overview: o,
        devices: d,
        findings: f.filter((x) => x.status === "open"),
        events: e,
        savedAt: new Date().toISOString(),
      });
    } catch (err) {
      setError(String((err as Error).message || err));
      setOffline(true);
    } finally {
      setLoading(false);
    }
  }, [client, ensureJwt, persist, persistSession]);

  useEffect(() => {
    if (ready && client) {
      void reload();
    }
  }, [ready]); // eslint-disable-line react-hooks/exhaustive-deps -- connect once when ready flips

  const runIds = useCallback(async () => {
    if (!client) return;
    setIdsBusy(true);
    setError("");
    try {
      const r = await client.idsStatus();
      setIdsStatus(r);
      setIdsSignals(r.signals || []);
      await reload();
    } catch (err) {
      setError(String((err as Error).message || err));
    } finally {
      setIdsBusy(false);
    }
  }, [client, reload]);

  const captureBaselines = useCallback(async () => {
    if (!client) return;
    setIdsBusy(true);
    setError("");
    try {
      await client.captureBaselines();
      await reload();
    } catch (err) {
      setError(String((err as Error).message || err));
    } finally {
      setIdsBusy(false);
    }
  }, [client, reload]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return devices.filter((d) => {
      if (deviceFilter === "anomaly" && !(Number(d.anomaly_score || 0) >= 40)) return false;
      if (!q) return true;
      return [d.display_name, d.hostname, d.owner, d.ip, d.mac, d.vendor, d.device_type]
        .filter(Boolean)
        .join(" ")
        .toLowerCase()
        .includes(q);
    });
  }, [devices, query, deviceFilter]);

  if (!ready) {
    return (
      <SafeAreaView style={styles.safe}>
        <View style={styles.form}>
          <Text style={styles.brand}>NetScanner</Text>
          <Text style={styles.sub}>Connect to your home agent (same Wi‑Fi)</Text>
          <Text style={styles.label}>Agent URL</Text>
          <TextInput
            style={styles.input}
            autoCapitalize="none"
            autoCorrect={false}
            placeholder="http://192.168.x.x:18080"
            placeholderTextColor="#6d8578"
            value={url}
            onChangeText={setUrl}
          />
          <Text style={styles.label}>API token (exchanges for JWT)</Text>
          <TextInput
            style={styles.input}
            autoCapitalize="none"
            autoCorrect={false}
            secureTextEntry
            placeholder="NETSCANNER_API_TOKEN"
            placeholderTextColor="#6d8578"
            value={token}
            onChangeText={setToken}
          />
          {connectivity ? (
            <Text style={connectivity.isHealthy ? styles.ok : styles.error}>{connectivity.detail}</Text>
          ) : null}
          <View style={styles.row}>
            <Pressable
              style={[styles.button, styles.secondaryBtn, { flex: 1 }]}
              onPress={() => {
                if (url.trim() && token.trim()) void testConnection();
              }}
            >
              <Text style={[styles.buttonText, { color: "#e7f2ec" }]}>
                {testing ? "Testing…" : "Test connection"}
              </Text>
            </Pressable>
            <Pressable
              style={[styles.button, { flex: 1 }]}
              onPress={async () => {
                if (!url.trim() || !token.trim()) return;
                try {
                  await AsyncStorage.setItem(
                    CREDS_KEY,
                    JSON.stringify({ url: url.trim(), token: token.trim() }),
                  );
                } catch {
                  /* ignore */
                }
                await persistSession(null);
                setReady(true);
              }}
            >
              <Text style={styles.buttonText}>Open companion</Text>
            </Pressable>
          </View>
        </View>
        <StatusBar style="light" />
      </SafeAreaView>
    );
  }

  return (
    <SafeAreaView style={styles.safe}>
      <View style={styles.bar}>
        <View>
          <Text style={styles.barTitle}>NetScanner</Text>
          <Text style={styles.meta}>
            {overview
              ? `${overview.online_count}/${overview.device_count} online · ${overview.open_findings} findings`
              : "Loading…"}
            {offline ? " · offline cache" : ""}
            {session ? " · JWT" : ""}
          </Text>
        </View>
        <Pressable
          onPress={async () => {
            await persistSession(null);
            setReady(false);
          }}
        >
          <Text style={styles.link}>Settings</Text>
        </Pressable>
      </View>

      <View style={styles.connBanner}>
        <Text style={styles.connText}>
          {connectivity
            ? `${connectivity.isHealthy ? "●" : "○"} ${connectivity.detail}`
            : "○ Connection not verified"}
        </Text>
        <Pressable onPress={() => void testConnection()}>
          <Text style={styles.link}>{testing ? "…" : "Test"}</Text>
        </Pressable>
      </View>

      <View style={styles.tabs}>
        {(["home", "devices", "ids", "health", "timeline", "findings", "events"] as Tab[]).map((t) => (
          <Pressable
            key={t}
            style={[styles.tab, tab === t && styles.tabOn]}
            onPress={() => {
              setTab(t);
              if (t === "health" && client) {
                void client.healthReport().then((r) => {
                  setHealthSummary(r.summary);
                  setHealthMarkdown(r.markdown);
                });
              }
              if (t === "timeline" && client) {
                void client.timeline(7).then(setTimeline);
              }
              if (t === "ids" && client) {
                void runIds();
              }
            }}
          >
            <Text style={styles.tabText}>{t[0].toUpperCase() + t.slice(1)}</Text>
          </Pressable>
        ))}
      </View>

      {error ? <Text style={styles.error}>{error}</Text> : null}

      {tab === "home" ? (
        <View style={{ padding: 12, gap: 10 }}>
          <Text style={styles.cardTitle}>
            {overview?.scanning_enabled
              ? overview.scan_mode === "demo"
                ? "Demo mode"
                : "Live"
              : "Consent needed"}
          </Text>
          <Text style={styles.cardBody}>
            {overview
              ? [overview.subnet, overview.local_ip ? `IP ${overview.local_ip}` : null, overview.firewall_provider]
                  .filter(Boolean)
                  .join(" · ")
              : "Pull devices tab to sync"}
          </Text>
          <Text style={styles.cardBody}>
            {overview
              ? `Anomaly ≥40: ${overview.high_anomaly_count ?? 0} · IDS findings: ${overview.ids_open_findings ?? 0}`
              : ""}
          </Text>
          <View style={styles.row}>
            <Pressable
              style={styles.smallBtn}
              onPress={async () => {
                if (!client) return;
                await client.runDiscovery();
                await reload();
              }}
            >
              <Text style={styles.smallBtnText}>Discover</Text>
            </Pressable>
            <Pressable
              style={styles.smallBtn}
              onPress={async () => {
                if (!client) return;
                await client.runEnrich();
                await reload();
              }}
            >
              <Text style={styles.smallBtnText}>Enrich</Text>
            </Pressable>
            <Pressable
              style={styles.smallBtn}
              onPress={async () => {
                if (!client) return;
                await client.runExposure();
                await reload();
              }}
            >
              <Text style={styles.smallBtnText}>Exposure</Text>
            </Pressable>
            <Pressable style={styles.smallBtn} onPress={() => void reload()}>
              <Text style={styles.smallBtnText}>Refresh</Text>
            </Pressable>
          </View>
          <View style={styles.row}>
            <Pressable style={styles.smallBtn} onPress={() => void runIds()} disabled={idsBusy}>
              <Text style={styles.smallBtnText}>{idsBusy ? "IDS…" : "IDS check"}</Text>
            </Pressable>
            <Pressable style={styles.smallBtn} onPress={() => void captureBaselines()} disabled={idsBusy}>
              <Text style={styles.smallBtnText}>Baselines</Text>
            </Pressable>
            <Pressable
              style={styles.smallBtn}
              onPress={() => {
                setDeviceFilter("anomaly");
                setTab("devices");
              }}
            >
              <Text style={styles.smallBtnText}>Anomaly list</Text>
            </Pressable>
          </View>
        </View>
      ) : tab === "ids" ? (
        <FlatList
          data={idsSignals}
          keyExtractor={(item, idx) => `${item.kind}-${item.title}-${idx}`}
          refreshControl={
            <RefreshControl refreshing={idsBusy || loading} onRefresh={() => void runIds()} tintColor="#3ecf8e" />
          }
          contentContainerStyle={{ padding: 12 }}
          ListHeaderComponent={
            <View style={{ gap: 8, marginBottom: 10 }}>
              <Text style={styles.cardTitle}>IDS-lite</Text>
              <Text style={styles.cardBody}>
                {idsStatus
                  ? `${idsStatus.signals.length} signal(s) · ${idsStatus.high_anomaly_devices} high-anomaly · ARP neighbors ${idsStatus.arp_neighbors}`
                  : "Pull to run ARP / DHCP / DNS checks"}
              </Text>
              <View style={styles.row}>
                <Pressable style={styles.smallBtn} onPress={() => void runIds()} disabled={idsBusy}>
                  <Text style={styles.smallBtnText}>{idsBusy ? "Running…" : "Run IDS"}</Text>
                </Pressable>
                <Pressable style={styles.smallBtn} onPress={() => void captureBaselines()} disabled={idsBusy}>
                  <Text style={styles.smallBtnText}>Capture baselines</Text>
                </Pressable>
              </View>
            </View>
          }
          ListEmptyComponent={<Text style={styles.sub}>No active IDS signals</Text>}
          renderItem={({ item }) => (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>
                [{item.severity}] {item.kind}
              </Text>
              <Text style={styles.cardBody}>{item.title}</Text>
              <Text style={styles.cardBody}>{item.detail}</Text>
              {item.recommended_action ? (
                <Text style={styles.cardBody}>{item.recommended_action}</Text>
              ) : null}
            </View>
          )}
        />
      ) : tab === "devices" ? (
        <>
          <TextInput
            style={styles.search}
            placeholder="Filter devices…"
            placeholderTextColor="#6d8578"
            value={query}
            onChangeText={setQuery}
            autoCapitalize="none"
          />
          <View style={[styles.row, { paddingHorizontal: 12 }]}>
            <Pressable
              style={[styles.smallBtn, deviceFilter === "all" && styles.dangerBtn]}
              onPress={() => setDeviceFilter("all")}
            >
              <Text style={styles.smallBtnText}>All</Text>
            </Pressable>
            <Pressable
              style={[styles.smallBtn, deviceFilter === "anomaly" && styles.dangerBtn]}
              onPress={() => setDeviceFilter("anomaly")}
            >
              <Text style={styles.smallBtnText}>Anomaly ≥40</Text>
            </Pressable>
          </View>
          <FlatList
            data={filtered}
            keyExtractor={(item) => String(item.id)}
            refreshControl={<RefreshControl refreshing={loading} onRefresh={reload} tintColor="#3ecf8e" />}
            contentContainerStyle={{ padding: 12 }}
            ListEmptyComponent={
              loading ? <ActivityIndicator color="#3ecf8e" /> : <Text style={styles.sub}>No devices</Text>
            }
            renderItem={({ item }) => (
              <View style={styles.card}>
                <Text style={styles.cardTitle}>
                  {item.online ? "● " : "○ "}
                  {deviceLabel(item)}
                </Text>
                <Text style={styles.cardBody}>
                  {item.ip} · {item.device_type || "unknown"} · {item.vendor || "—"}
                </Text>
                <Text style={styles.cardBody}>
                  {item.owner ? `owner ${item.owner} · ` : ""}
                  risk {item.risk_score} · anomaly {item.anomaly_score ?? 0}
                  {item.is_trusted ? " · trusted" : item.is_known ? " · known" : " · unknown"}
                  {item.baseline_ports_json ? ` · baseline ${item.baseline_ports_json}` : ""}
                </Text>
                <View style={styles.row}>
                  <Pressable
                    style={styles.smallBtn}
                    onPress={() => {
                      const prompt = (Alert as unknown as { prompt?: typeof Alert.prompt }).prompt;
                      if (typeof prompt === "function") {
                        prompt(
                          "Rename device",
                          "Custom display name",
                          async (name?: string) => {
                            if (!client || name == null) return;
                            await client.renameDevice(item.id, name.trim());
                            await reload();
                          },
                          "plain-text",
                          item.display_name || "",
                        );
                      } else {
                        Alert.alert("Rename", "Use the web dashboard Details panel to set a display name.");
                      }
                    }}
                  >
                    <Text style={styles.smallBtnText}>Rename</Text>
                  </Pressable>
                  <Pressable
                    style={styles.smallBtn}
                    onPress={async () => {
                      if (!client) return;
                      await client.disposition(item.id, "trust", false);
                      await reload();
                    }}
                  >
                    <Text style={styles.smallBtnText}>Trust</Text>
                  </Pressable>
                  <Pressable
                    style={styles.smallBtn}
                    onPress={async () => {
                      if (!client) return;
                      await client.disposition(item.id, "guest", true);
                      await reload();
                    }}
                  >
                    <Text style={styles.smallBtnText}>Guest</Text>
                  </Pressable>
                  <Pressable
                    style={[styles.smallBtn, styles.dangerBtn]}
                    onPress={async () => {
                      if (!client) return;
                      await client.disposition(item.id, "block", true);
                      await reload();
                    }}
                  >
                    <Text style={styles.smallBtnText}>Block</Text>
                  </Pressable>
                  <Pressable
                    style={[styles.smallBtn, styles.dangerBtn]}
                    onPress={async () => {
                      if (!client) return;
                      await client.pauseMac(item.id, item.mac, "Companion-approved pause");
                      await reload();
                    }}
                  >
                    <Text style={styles.smallBtnText}>Pause</Text>
                  </Pressable>
                </View>
              </View>
            )}
          />
        </>
      ) : tab === "health" ? (
        <FlatList
          data={[1]}
          keyExtractor={() => "health"}
          refreshControl={
            <RefreshControl
              refreshing={loading}
              onRefresh={async () => {
                if (!client) return;
                const r = await client.healthReport();
                setHealthSummary(r.summary);
                setHealthMarkdown(r.markdown);
                await reload();
              }}
              tintColor="#3ecf8e"
            />
          }
          contentContainerStyle={{ padding: 12 }}
          renderItem={() => (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>{healthSummary || "Network health"}</Text>
              <Text style={styles.cardBody}>
                {overview
                  ? `WAN ${overview.wan_up == null ? "—" : overview.wan_up ? "up" : "down"} · DNS ${
                      overview.dns_ok == null ? "—" : overview.dns_ok ? "ok" : "fail"
                    } · ${overview.wan_latency_ms != null ? `${Math.round(overview.wan_latency_ms)} ms` : "—"} · anomaly ${overview.high_anomaly_count ?? 0} · IDS ${overview.ids_open_findings ?? 0}`
                  : "Pull to refresh"}
              </Text>
              <Text style={[styles.cardBody, { fontFamily: "monospace", marginTop: 8 }]}>
                {healthMarkdown || "Open this tab to load the report."}
              </Text>
            </View>
          )}
        />
      ) : tab === "timeline" ? (
        <FlatList
          data={timeline}
          keyExtractor={(item, idx) => `${item.kind}-${item.created_at}-${idx}`}
          refreshControl={
            <RefreshControl
              refreshing={loading}
              onRefresh={async () => {
                if (!client) return;
                setTimeline(await client.timeline(7));
              }}
              tintColor="#3ecf8e"
            />
          }
          contentContainerStyle={{ padding: 12 }}
          ListEmptyComponent={<Text style={styles.sub}>No timeline items yet</Text>}
          renderItem={({ item }) => (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>
                {item.kind} · {item.title}
              </Text>
              <Text style={styles.cardBody}>{item.detail}</Text>
              <Text style={styles.cardBody}>{item.created_at}</Text>
            </View>
          )}
        />
      ) : tab === "findings" ? (
        <FlatList
          data={findings}
          keyExtractor={(item) => String(item.id)}
          refreshControl={<RefreshControl refreshing={loading} onRefresh={reload} tintColor="#3ecf8e" />}
          contentContainerStyle={{ padding: 12 }}
          ListEmptyComponent={
            loading ? <ActivityIndicator color="#3ecf8e" /> : <Text style={styles.sub}>No open findings</Text>
          }
          renderItem={({ item }) => (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>
                [{item.severity}] {item.title}
              </Text>
              <Text style={styles.cardBody}>{item.detail}</Text>
            </View>
          )}
        />
      ) : (
        <FlatList
          data={events}
          keyExtractor={(item) => String(item.id)}
          refreshControl={<RefreshControl refreshing={loading} onRefresh={reload} tintColor="#3ecf8e" />}
          contentContainerStyle={{ padding: 12 }}
          ListEmptyComponent={
            loading ? <ActivityIndicator color="#3ecf8e" /> : <Text style={styles.sub}>No events</Text>
          }
          renderItem={({ item }) => (
            <View style={styles.card}>
              <Text style={styles.cardTitle}>{item.event_type}</Text>
              <Text style={styles.cardBody}>{item.message}</Text>
              <Text style={styles.cardBody}>{item.created_at}</Text>
            </View>
          )}
        />
      )}
      <StatusBar style="light" />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  safe: { flex: 1, backgroundColor: "#0b1210" },
  form: { flex: 1, padding: 24, justifyContent: "center", gap: 10 },
  brand: { color: "#e7f2ec", fontSize: 32, fontWeight: "700" },
  sub: { color: "#8aa397", marginBottom: 16 },
  label: { color: "#8aa397", fontSize: 12, textTransform: "uppercase" },
  input: {
    borderWidth: 1,
    borderColor: "#2a3d34",
    backgroundColor: "#17241f",
    color: "#e7f2ec",
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 12,
    marginBottom: 8,
  },
  search: {
    marginHorizontal: 12,
    marginTop: 8,
    borderWidth: 1,
    borderColor: "#2a3d34",
    backgroundColor: "#17241f",
    color: "#e7f2ec",
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 10,
  },
  button: {
    marginTop: 8,
    backgroundColor: "#2a8f62",
    borderRadius: 10,
    paddingVertical: 14,
    alignItems: "center",
  },
  secondaryBtn: { backgroundColor: "#2a3d34" },
  buttonText: { color: "#062116", fontWeight: "700", fontSize: 14, textAlign: "center" },
  ok: { color: "#3ecf8e", paddingHorizontal: 4, marginBottom: 4 },
  connBanner: {
    marginHorizontal: 12,
    marginTop: 8,
    paddingHorizontal: 12,
    paddingVertical: 10,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: "#2a3d34",
    backgroundColor: "#121c18",
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
  },
  connText: { color: "#8aa397", fontSize: 12, flex: 1, paddingRight: 8 },
  bar: {
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderBottomWidth: 1,
    borderBottomColor: "#2a3d34",
    flexDirection: "row",
    justifyContent: "space-between",
    alignItems: "center",
  },
  barTitle: { color: "#e7f2ec", fontWeight: "700" },
  meta: { color: "#8aa397", fontSize: 12, marginTop: 2 },
  link: { color: "#3ecf8e" },
  tabs: { flexDirection: "row", gap: 8, padding: 12 },
  tab: {
    flex: 1,
    paddingVertical: 10,
    borderRadius: 10,
    borderWidth: 1,
    borderColor: "#2a3d34",
    alignItems: "center",
    backgroundColor: "#121c18",
  },
  tabOn: { borderColor: "#3ecf8e", backgroundColor: "#1b3a2d" },
  tabText: { color: "#e7f2ec", fontWeight: "600", fontSize: 12 },
  error: { color: "#e86a5c", paddingHorizontal: 12, marginBottom: 4 },
  card: {
    borderWidth: 1,
    borderColor: "#2a3d34",
    backgroundColor: "#17241f",
    borderRadius: 12,
    padding: 12,
    marginBottom: 8,
  },
  cardTitle: { color: "#e7f2ec", fontWeight: "700", marginBottom: 4 },
  cardBody: { color: "#8aa397", fontSize: 13, marginBottom: 2 },
  row: { flexDirection: "row", flexWrap: "wrap", gap: 8, marginTop: 10 },
  smallBtn: {
    backgroundColor: "#2a3d34",
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
  },
  dangerBtn: { backgroundColor: "#8f342c" },
  smallBtnText: { color: "#e7f2ec", fontWeight: "600", fontSize: 12 },
});
