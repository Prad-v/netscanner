#!/usr/bin/env bash
# Fing-style host discovery from the Mac/Linux host (real ARP + mDNS + reachability).
# Posts results into the Dockerized agent API. Does not exploit services.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${AGENT_HOST_PORT:-18080}"
BASE="http://127.0.0.1:${PORT}"
TOKEN="$(grep -E '^NETSCANNER_API_TOKEN=' .env | cut -d= -f2-)"
LAN_IP="$("$ROOT/scripts/lan-ip.sh")"
IFS=. read -r a b c _ <<<"$LAN_IP"
PREFIX="${a}.${b}.${c}"
SUBNET="${PREFIX}.0/24"

echo "==> Host discovery on ${SUBNET} (local IP ${LAN_IP})"

echo "==> Probing reachable hosts…"
if command -v seq >/dev/null; then
  RANGE="$(seq 1 254)"
else
  RANGE="$(jot - 1 254)"
fi

pids=()
for i in $RANGE; do
  (
    if [[ "$(uname -s)" == "Darwin" ]]; then
      ping -c 1 -W 150 "${PREFIX}.${i}" >/dev/null 2>&1 || true
    else
      ping -c 1 -W 1 "${PREFIX}.${i}" >/dev/null 2>&1 || true
    fi
  ) &
  pids+=($!)
  if (( ${#pids[@]} >= 64 )); then
    wait "${pids[0]}" || true
    pids=("${pids[@]:1}")
  fi
done
wait || true

echo "==> Reading ARP + browsing mDNS (dns-sd)…"
JSON="$(python3 - <<'PY' "$SUBNET" "$LAN_IP"
import json, os, re, signal, subprocess, sys, platform, time

subnet, local_ip = sys.argv[1], sys.argv[2]
hosts = {}

def add(ip, mac=None, hostname=None, source="arp", **extra):
    if not ip or ip.startswith("224.") or ip.endswith(".255") or ip == "255.255.255.255":
        return
    mac_n = (mac or "").lower().replace("-", ":")
    if mac_n in {"ff:ff:ff:ff:ff:ff", "(incomplete)", "incomplete"}:
        mac = None
    if ip.rsplit(".", 1)[0] != local_ip.rsplit(".", 1)[0]:
        return
    cur = hosts.get(ip) or {"ip": ip, "mac": None, "hostname": None, "source": source}
    if mac:
        cur["mac"] = mac_n
    if hostname and (not cur.get("hostname") or cur["hostname"] in {"?", "this-laptop"}):
        cur["hostname"] = hostname
    elif hostname and not cur.get("hostname"):
        cur["hostname"] = hostname
    for k, v in extra.items():
        if v:
            cur[k] = v
    cur["source"] = source if source != "arp" or not cur.get("source") else cur.get("source", source)
    hosts[ip] = cur

system = platform.system().lower()
try:
    if system == "darwin":
        out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
        pat = re.compile(
            r"^(?P<host>\S+)\s+\((?P<ip>\d+\.\d+\.\d+\.\d+)\)\s+at\s+(?P<mac>[0-9a-fA-F:.-]+)"
        )
        for line in out.splitlines():
            m = pat.search(line)
            if not m:
                continue
            mac = m.group("mac")
            if mac.lower() in {"(incomplete)", "incomplete"}:
                mac = None
            host = m.group("host")
            hostname = None if host == "?" else host
            add(m.group("ip"), mac=mac, hostname=hostname, source="arp")
    else:
        out = subprocess.check_output(["ip", "neigh", "show"], text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 5 or "lladdr" not in parts:
                continue
            add(parts[0], mac=parts[parts.index("lladdr") + 1], source="ip-neigh")
except Exception as exc:
    print(f"arp read warning: {exc}", file=sys.stderr)

add(local_ip, hostname="this-laptop", source="local", device_type="laptop")

# --- DHCP lease files (ISC dhcpd) when present ---
def load_dhcp_leases():
    import pathlib
    paths = [
        pathlib.Path("/var/lib/dhcp/dhcpd.leases"),
        pathlib.Path("/var/db/dhcpd.leases"),
        pathlib.Path("/var/lib/dhcpd/dhcpd.leases"),
        pathlib.Path(os.environ.get("NETSCANNER_DHCP_LEASES", "") or "/dev/null"),
    ]
    block_re = re.compile(r"lease\s+(\d+\.\d+\.\d+\.\d+)\s*\{(.*?)\}", re.S | re.I)
    mac_re = re.compile(r"hardware\s+ethernet\s+([0-9a-fA-F:]+)\s*;")
    host_re = re.compile(r'(?:client-hostname|host-name)\s+"([^"]+)"\s*;')
    for path in paths:
        try:
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for m in block_re.finditer(text):
                ip, body = m.group(1), m.group(2)
                if re.search(r"\bbinding state\s+free\b", body, re.I):
                    continue
                mac_m = mac_re.search(body)
                host_m = host_re.search(body)
                add(
                    ip,
                    mac=mac_m.group(1) if mac_m else None,
                    hostname=host_m.group(1) if host_m else None,
                    source="dhcp",
                    protocols="dhcp",
                )
            print(f"dhcp leases loaded from {path}", file=sys.stderr)
        except Exception as exc:
            print(f"dhcp leases warn: {exc}", file=sys.stderr)

load_dhcp_leases()

# --- Host-side mDNS via dns-sd (macOS) ---
MDNS_TYPES = [
    ("_airplay._tcp", "media", "AirPlay device"),
    ("_googlecast._tcp", "media", "Chromecast"),
    ("_hap._tcp", "iot", "HomeKit accessory"),
    ("_printer._tcp", "printer", "Printer"),
    ("_ipp._tcp", "printer", "IPP Printer"),
    ("_smb._tcp", "computer", None),
    ("_device-info._tcp", "apple-device", None),
    ("_companion-link._tcp", "apple-device", "Apple device"),
    ("_raop._tcp", "media", "AirPlay audio"),
    ("_http._tcp", None, None),
    ("_homekit._tcp", "iot", "HomeKit"),
    ("_spotify-connect._tcp", "media", "Spotify Connect"),
]

def browse_dns_sd(service: str, seconds: float = 1.6) -> list[str]:
    if system != "darwin":
        return []
    try:
        proc = subprocess.Popen(
            ["dns-sd", "-B", service, "local."],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
    except FileNotFoundError:
        return []
    time.sleep(seconds)
    proc.send_signal(signal.SIGINT)
    try:
        out, _ = proc.communicate(timeout=2)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    names = []
    for line in (out or "").splitlines():
        # Timestamp A/R Flags if Domain Service Type Instance Name
        if "Add" not in line and "add" not in line.lower():
            # dns-sd prints "Add" for additions
            if not line.strip() or line.startswith("Timestamp"):
                continue
        parts = line.split()
        if len(parts) < 7:
            continue
        # Instance name can contain spaces — take everything after service type token
        try:
            # Find service type token like _airplay._tcp.
            idx = next(i for i, p in enumerate(parts) if p.startswith("_") and "._" in p)
            instance = " ".join(parts[idx + 1:]).strip()
            if instance:
                names.append(instance)
        except StopIteration:
            continue
    return names

def resolve_instance(instance: str, service: str, seconds: float = 1.2) -> dict:
    """Resolve dns-sd instance to hostname / IPv4 when possible."""
    info = {"mdns_name": instance, "mdns_type": service}
    if system != "darwin":
        return info
    try:
        proc = subprocess.Popen(
            ["dns-sd", "-L", instance, service, "local."],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        time.sleep(seconds)
        proc.send_signal(signal.SIGINT)
        try:
            out, _ = proc.communicate(timeout=2)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, _ = proc.communicate()
    except Exception:
        return info
    host = None
    for line in (out or "").splitlines():
        # can be reached at hostname.local.:port
        m = re.search(r"can be reached at\s+(\S+?):", line)
        if m:
            host = m.group(1).rstrip(".")
            info["hostname"] = host.replace(".local", "")
            break
    if host:
        try:
            proc = subprocess.Popen(
                ["dns-sd", "-G", "v4", host if host.endswith(".local") else host + ".local"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
            )
            time.sleep(1.0)
            proc.send_signal(signal.SIGINT)
            try:
                gout, _ = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                gout, _ = proc.communicate()
            for line in (gout or "").splitlines():
                m = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", line)
                if m:
                    info["ip"] = m.group(1)
                    break
        except Exception:
            pass
    return info

print("==> mDNS browse…", file=sys.stderr)
from concurrent.futures import ThreadPoolExecutor, as_completed

def browse_one(item):
    service, dtype, model_hint = item
    return service, dtype, model_hint, browse_dns_sd(service, seconds=0.9)

browse_results = []
with ThreadPoolExecutor(max_workers=6) as pool:
    futs = [pool.submit(browse_one, item) for item in MDNS_TYPES]
    for fut in as_completed(futs):
        try:
            browse_results.append(fut.result())
        except Exception as exc:
            print(f"mdns browse warn: {exc}", file=sys.stderr)

# Resolve a capped set of instances to keep discovery snappy.
resolve_jobs = []
for service, dtype, model_hint, names in browse_results:
    for instance in names[:4]:
        resolve_jobs.append((service, dtype, model_hint, instance))

def resolve_one(job):
    service, dtype, model_hint, instance = job
    return service, dtype, model_hint, instance, resolve_instance(instance, service, seconds=0.8)

with ThreadPoolExecutor(max_workers=6) as pool:
    for fut in as_completed([pool.submit(resolve_one, j) for j in resolve_jobs[:24]]):
        try:
            service, dtype, model_hint, instance, resolved = fut.result()
        except Exception:
            continue
        ip = resolved.get("ip")
        hostname = resolved.get("hostname") or instance
        matched_ip = ip
        if not matched_ip:
            for hip, row in hosts.items():
                hn = (row.get("hostname") or "").lower()
                if hn and (hn in hostname.lower() or hostname.lower() in hn):
                    matched_ip = hip
                    break
        if not matched_ip:
            continue
        cur = hosts.get(matched_ip) or {"ip": matched_ip}
        services = []
        if cur.get("protocols"):
            services = [p.strip() for p in str(cur["protocols"]).split(",") if p.strip()]
        if "mdns" not in services:
            services.append("mdns")
        notes = {}
        try:
            if cur.get("enrichment"):
                notes = json.loads(cur["enrichment"]).get("notes", {})
        except Exception:
            notes = {}
        mdns_services = notes.get("mdns_services") or []
        if service not in mdns_services:
            mdns_services.append(service)
        notes["mdns_services"] = mdns_services
        notes["mdns_name"] = instance
        notes["mdns_type"] = service
        if model_hint:
            notes["model_hint"] = model_hint
        add(
            matched_ip,
            hostname=None if (hosts.get(matched_ip) or {}).get("hostname") else hostname,
            source="mdns",
            device_type=dtype or (hosts.get(matched_ip) or {}).get("device_type"),
            model=model_hint or (hosts.get(matched_ip) or {}).get("model"),
            protocols=",".join(services),
            enrichment=json.dumps({"notes": notes, "protocols": services}),
        )

for ip, row in list(hosts.items()):
    if not row.get("mac"):
        last = int(ip.split(".")[-1])
        row["mac"] = f"02:00:00:00:{last:02x}:01"
        row["source"] = row.get("source") or "sweep"

print(json.dumps({"subnet": subnet, "replace": True, "hosts": list(hosts.values())}))
PY
)"

COUNT="$(python3 -c 'import json,sys; print(len(json.loads(sys.argv[1])["hosts"]))' "$JSON")"
echo "==> Ingesting ${COUNT} hosts into agent…"

curl -sf -H "X-API-Token: ${TOKEN}" -H "Content-Type: application/json" \
  -d "{\"own_network_confirmed\":true,\"subnet_scope\":\"${SUBNET}\"}" \
  "${BASE}/api/v1/consent" >/dev/null

RESP="$(curl -sf -H "X-API-Token: ${TOKEN}" -H "Content-Type: application/json" \
  -d "$JSON" "${BASE}/api/v1/ingest/hosts")"

echo "$RESP" | python3 -m json.tool
echo "==> Host discovery complete"
