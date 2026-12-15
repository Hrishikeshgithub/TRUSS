#!/usr/bin/env bash
# Live TRUSS demo on Linux (tested on Ubuntu 24.04 in WSL2).
#
# It starts PostgreSQL, the control server and the relay, then creates two
# network namespaces that stand in for two devices on different networks. The
# namespaces have NO route to each other, so the only way they can talk is
# through the relay. Two trussd agents bring up real WireGuard tunnels
# (TUN interfaces named truss0) and the script pings and fetches a web page
# across them.
#
# Run as root, after building the Linux binaries on your PC:
#   go build -o bin/linux/ ./server/cmd/controlserver ./relay/cmd/relayserver ./agent/cmd/truss ./agent/cmd/trussd   (with GOOS=linux)
#   wsl -d Ubuntu -u root -- bash scripts/wsl-demo.sh
#
# Everything lives under /tmp/truss-demo and is removed on exit. The demo uses
# throw-away random secrets; nothing is printed or stored outside /tmp.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run as root (it creates network namespaces and TUN devices)." >&2; exit 1; }

SRC_BIN="${1:-$(cd "$(dirname "$0")/../bin/linux" && pwd)}"
WORK=/tmp/truss-demo
NS_A=truss-a
NS_B=truss-b
HOST_IP=10.200.0.1            # address both namespaces use to reach the servers
DB=truss_demo
PGPORT_DEMO=55432        # own port: 5432 may already be taken (e.g. by a forwarded Docker database)
PGVER=$(ls /usr/lib/postgresql 2>/dev/null | sort -V | tail -1 || true)

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

cleanup() {
  set +e
  for p in "$WORK"/*.pid; do [[ -f "$p" ]] && kill "$(cat "$p")" 2>/dev/null; done
  sleep 1
  ip netns del "$NS_A" 2>/dev/null
  ip netns del "$NS_B" 2>/dev/null
  ip link del veth-a 2>/dev/null
  ip link del veth-b 2>/dev/null
  ip addr del "$HOST_IP/32" dev lo 2>/dev/null
  [[ -n "${PGVER:-}" ]] && pg_dropcluster --stop "$PGVER" truss_demo 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT
cleanup 2>/dev/null || true
mkdir -p "$WORK"

say "1. Preparing: dependencies and binaries"
need=()
command -v ping >/dev/null || need+=(iputils-ping)
command -v curl >/dev/null || need+=(curl)
command -v python3 >/dev/null || need+=(python3)
[[ -d /usr/lib/postgresql ]] || need+=(postgresql)
if (( ${#need[@]} )); then
  echo "installing: ${need[*]} (running apt-get update first)"
  apt-get update -qq >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" >/dev/null
fi
command -v pg_createcluster >/dev/null || { echo "PostgreSQL tools are missing; install the postgresql package." >&2; exit 1; }
PGVER=$(ls /usr/lib/postgresql | sort -V | tail -1)
for b in controlserver relayserver truss trussd; do
  install -m 0755 "$SRC_BIN/$b" "$WORK/$b"
done

say "2. Starting a throw-away PostgreSQL $PGVER cluster on port $PGPORT_DEMO"
pg_ctlcluster "$PGVER" main stop 2>/dev/null || true   # the package's default cluster is not needed
pg_dropcluster --stop "$PGVER" truss_demo 2>/dev/null || true
pg_createcluster "$PGVER" truss_demo --port "$PGPORT_DEMO" >/dev/null
pg_ctlcluster "$PGVER" truss_demo start
for _ in $(seq 1 30); do pg_isready -q -p "$PGPORT_DEMO" && break; sleep 1; done
pg_isready -q -p "$PGPORT_DEMO" || { echo "PostgreSQL did not start" >&2; exit 1; }
DB_PASS=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
su postgres -c "psql -q -p $PGPORT_DEMO -c \"CREATE ROLE truss_demo LOGIN PASSWORD '$DB_PASS'\" -c \"CREATE DATABASE $DB OWNER truss_demo\""
export DATABASE_URL="postgres://truss_demo:$DB_PASS@127.0.0.1:$PGPORT_DEMO/$DB?sslmode=disable"

say "3. Network: two namespaces that cannot reach each other"
ip addr add "$HOST_IP/32" dev lo
sysctl -qw net.ipv4.ip_forward=0   # make sure the host does not route between them
i=1
for pair in "$NS_A:veth-a" "$NS_B:veth-b"; do
  ns=${pair%%:*}; veth=${pair##*:}
  ip netns add "$ns"
  ip link add "$veth" type veth peer name eth0 netns "$ns"
  ip addr add "10.200.$i.1/24" dev "$veth"; ip link set "$veth" up
  ip -n "$ns" addr add "10.200.$i.2/24" dev eth0
  ip -n "$ns" link set eth0 up; ip -n "$ns" link set lo up
  ip -n "$ns" route add "$HOST_IP/32" via "10.200.$i.1"
  i=$((i+1))
done
echo "direct path check (must FAIL, the namespaces are isolated):"
if ip netns exec "$NS_A" ping -c1 -W1 10.200.2.2 >/dev/null 2>&1; then echo "  UNEXPECTED: laptop reached the phone's network directly"; exit 1; fi
echo "  laptop cannot reach the phone's network directly - good"

say "4. Starting the relay and the control server"
export TRUSS_RELAY_SECRET=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
export TRUSS_ENROLL_KEY=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
TRUSS_RELAY_LISTEN=0.0.0.0:8443 nohup "$WORK/relayserver" >"$WORK/relay.log" 2>&1 & echo $! >"$WORK/relay.pid"
TRUSS_LISTEN_ADDR=0.0.0.0:8080 TRUSS_RELAY_ADDR="tcp://$HOST_IP:8443" nohup "$WORK/controlserver" >"$WORK/server.log" 2>&1 & echo $! >"$WORK/server.pid"
for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:8080/healthz" >/dev/null && break; sleep 0.5; done
curl -sf "http://127.0.0.1:8080/healthz" >/dev/null || { echo "control server did not start:"; tail -5 "$WORK/server.log"; exit 1; }
echo "control server and relay are up"

say "5. Registering two devices (each in its own namespace)"
export TRUSS_SERVER="http://$HOST_IP:8080"
run_in() { local ns=$1 dir=$2; shift 2; ip netns exec "$ns" env TRUSS_STATE_DIR="$WORK/$dir" "$@"; }
run_in "$NS_A" laptop "$WORK/truss" register --name laptop
run_in "$NS_B" phone  "$WORK/truss" register --name phone

say "6. Starting the agents (real TUN interfaces + WireGuard through the relay)"
run_in "$NS_A" laptop "$WORK/trussd" --poll 2s >"$WORK/trussd-laptop.log" 2>&1 & echo $! >"$WORK/trussd-laptop.pid"
run_in "$NS_B" phone  "$WORK/trussd" --poll 2s >"$WORK/trussd-phone.log"  2>&1 & echo $! >"$WORK/trussd-phone.pid"
for _ in $(seq 1 40); do
  ip -n "$NS_A" link show truss0 >/dev/null 2>&1 && ip -n "$NS_B" link show truss0 >/dev/null 2>&1 && break; sleep 0.5
done
echo "laptop interface:"; ip -n "$NS_A" -br addr show truss0
echo "phone interface:";  ip -n "$NS_B" -br addr show truss0

say "7. Ping laptop -> phone across the tunnel (via the relay)"
ok=0
for _ in $(seq 1 15); do
  if ip netns exec "$NS_A" ping -c 3 -W 2 100.64.0.2; then ok=1; break; fi
  sleep 1
done
(( ok )) || { echo "PING FAILED"; echo "--- laptop log"; tail -15 "$WORK/trussd-laptop.log"; echo "--- phone log"; tail -15 "$WORK/trussd-phone.log"; echo "--- relay log"; tail -8 "$WORK/relay.log"; exit 1; }

say "8. Fetch a web page on the phone from the laptop"
mkdir -p "$WORK/www" && echo "hello from the phone, delivered through TRUSS" >"$WORK/www/hello.txt"
ip netns exec "$NS_B" python3 -m http.server 8000 --bind 100.64.0.2 --directory "$WORK/www" >"$WORK/http.log" 2>&1 & echo $! >"$WORK/http.pid"
sleep 1
ip netns exec "$NS_A" curl -sS --max-time 10 http://100.64.0.2:8000/hello.txt

say "9. Ping the other direction (phone -> laptop)"
ip netns exec "$NS_B" ping -c 2 -W 2 100.64.0.1

say "10. What the device sees (truss netmap, no secrets shown)"
run_in "$NS_A" laptop "$WORK/truss" netmap

say "11. Relay log (connections only, never payloads)"
grep -E "client connected" "$WORK/relay.log" | sed -E 's/.*"msg":"([^"]*)".*"key":"([^"]*)".*/  \1 (key \2...)/' || true

say "DONE - the tunnel works. Cleaning up."
