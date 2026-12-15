#!/usr/bin/env bash
# NAT traversal lab (research experiment E1/E2) for Linux or WSL2.
#
# Builds this network for every scenario, then measures what TRUSS does:
#
#   device A (lan-a) --- NAT A (nat-a) ---+
#                                         +--- "internet" (this host, 10.0.0.1) ---> control server,
#   device B (lan-b) --- NAT B (nat-b) ---+                                           relay, STUN server
#
# Each NAT is a Linux network namespace with iptables rules:
#   cone       MASQUERADE: one public port per private port, whatever the destination
#              (endpoint-independent mapping, stateful filtering = "port-restricted cone")
#   symmetric  MASQUERADE --random: a different public port for every destination
#   public     no NAT: the device is directly reachable from the "internet"
#
# For each scenario it records whether a direct path formed, how long it took,
# round-trip time and download speed across the tunnel. A relay-only run of the
# same topology gives the baseline for the cost of going through the relay.
#
# Usage (as root):  RUNS=3 bash research/experiments/nat-lab.sh [path/to/bin/linux]
#   ONLY="both cone NATs"  run just one scenario (substring match)
#   DEBUG=1                print agent logs and extra details
#   LAB_DELAY_MS=15        one-way delay added on each link between a NAT and the
#                          "internet" (0 disables). Real networks have latency;
#                          without it, "simultaneous" probes are not meaningfully
#                          simultaneous.
# Output: a table, plus a CSV in research/experiments/results/.
# Everything it creates is removed on exit.
set -euo pipefail

[[ $EUID -eq 0 ]] || { echo "Run as root (it creates network namespaces and TUN devices)." >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
SRC_BIN="${1:-$REPO/bin/linux}"
RUNS="${RUNS:-1}"
WAIT_DIRECT="${WAIT_DIRECT:-40}"            # seconds to wait for a direct path before giving up
RESULTS_DIR="${RESULTS_DIR:-$REPO/research/experiments/results}"
LAB_DELAY_MS="${LAB_DELAY_MS:-15}"
ONLY="${ONLY:-}"
DEBUG="${DEBUG:-0}"
WORK=/tmp/truss-lab
PGPORT=55433
DB=truss_lab
INET=10.0.0.1

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
IPT=""

cleanup_net() {
  set +e
  for p in "$WORK"/*.pid; do [[ -f "$p" ]] && kill "$(cat "$p")" 2>/dev/null && rm -f "$p"; done
  sleep 1
  for ns in lan-a lan-b nat-a nat-b; do ip netns del "$ns" 2>/dev/null; done
  ip link del ve-a 2>/dev/null; ip link del ve-b 2>/dev/null; ip link del br-inet 2>/dev/null
  ip route del 192.168.1.0/24 2>/dev/null; ip route del 192.168.2.0/24 2>/dev/null
}
cleanup_all() {
  cleanup_net
  set +e
  [[ -n "${OLD_FORWARD:-}" ]] && sysctl -qw net.ipv4.ip_forward="$OLD_FORWARD"
  pg_dropcluster --stop "$PGVER" truss_lab 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup_all EXIT

say "Preparing"
mkdir -p "$WORK" "$RESULTS_DIR"
need=()
command -v ping >/dev/null || need+=(iputils-ping)
command -v curl >/dev/null || need+=(curl)
command -v python3 >/dev/null || need+=(python3)
command -v iptables-legacy >/dev/null || command -v iptables >/dev/null || need+=(iptables)
[[ -d /usr/lib/postgresql ]] || need+=(postgresql)
if (( ${#need[@]} )); then
  echo "installing: ${need[*]}"
  apt-get update -qq >/dev/null
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "${need[@]}" >/dev/null
fi
IPT="$(command -v iptables-legacy || command -v iptables)"
modprobe iptable_nat 2>/dev/null || true
PGVER=$(ls /usr/lib/postgresql | sort -V | tail -1)
for b in controlserver relayserver truss trussd; do install -m 0755 "$SRC_BIN/$b" "$WORK/$b"; done

OLD_FORWARD=$(sysctl -n net.ipv4.ip_forward)
sysctl -qw net.ipv4.ip_forward=1                # the host must forward for the "public" scenario
modprobe sch_netem 2>/dev/null || true
command -v tc >/dev/null || echo "note: tc not found; LAB_DELAY_MS has no effect"
pg_ctlcluster "$PGVER" main stop 2>/dev/null || true
pg_dropcluster --stop "$PGVER" truss_lab 2>/dev/null || true
pg_createcluster "$PGVER" truss_lab --port "$PGPORT" >/dev/null
pg_ctlcluster "$PGVER" truss_lab start
for _ in $(seq 1 30); do pg_isready -q -p "$PGPORT" && break; sleep 1; done
DB_PASS=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24)
su postgres -c "psql -q -p $PGPORT -c \"CREATE ROLE truss_lab LOGIN PASSWORD '$DB_PASS'\""
export DATABASE_URL="postgres://truss_lab:$DB_PASS@127.0.0.1:$PGPORT/$DB?sslmode=disable"
export TRUSS_RELAY_SECRET=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)
export TRUSS_ENROLL_KEY=$(head -c 32 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)

# ---------------------------------------------------------------- topology
# build_net <modeA> <modeB>   mode: cone | symmetric | public
build_net() {
  local modeA=$1 modeB=$2
  cleanup_net
  ip link add br-inet type bridge
  ip addr add "$INET/24" dev br-inet
  ip link set br-inet up
  local idx=1 side mode
  for side in a b; do
    mode=$modeA; [[ $side == b ]] && mode=$modeB
    local n=$((idx + 1))                      # nat-a: 10.0.0.2, nat-b: 10.0.0.3
    ip netns add "nat-$side"; ip netns add "lan-$side"
    ip link add "ve-$side" type veth peer name ext0 netns "nat-$side"
    ip link set "ve-$side" master br-inet; ip link set "ve-$side" up
    ip -n "nat-$side" addr add "10.0.0.$n/24" dev ext0
    ip -n "nat-$side" link set ext0 up; ip -n "nat-$side" link set lo up
    ip -n "nat-$side" link add in0 type veth peer name eth0 netns "lan-$side"
    ip -n "nat-$side" addr add "192.168.$idx.1/24" dev in0; ip -n "nat-$side" link set in0 up
    ip -n "lan-$side" addr add "192.168.$idx.2/24" dev eth0
    ip -n "lan-$side" link set eth0 up; ip -n "lan-$side" link set lo up
    ip -n "lan-$side" route add default via "192.168.$idx.1"
    ip -n "nat-$side" route add default via "$INET"
    ip netns exec "nat-$side" sysctl -qw net.ipv4.ip_forward=1
    if (( LAB_DELAY_MS > 0 )); then
      ip netns exec "nat-$side" tc qdisc add dev ext0 root netem delay "${LAB_DELAY_MS}ms" 2>/dev/null || true
      tc qdisc add dev "ve-$side" root netem delay "${LAB_DELAY_MS}ms" 2>/dev/null || true
    fi
    case $mode in
      cone)      ip netns exec "nat-$side" "$IPT" -t nat -A POSTROUTING -o ext0 -j MASQUERADE ;;
      symmetric) ip netns exec "nat-$side" "$IPT" -t nat -A POSTROUTING -o ext0 -j MASQUERADE --random ;;
      public)    ip route add "192.168.$idx.0/24" via "10.0.0.$n" ;;      # the internet can reach the device directly
      *) echo "unknown NAT mode $mode" >&2; exit 1 ;;
    esac
    idx=$((idx + 1))
  done
}

start_servers() {
  su postgres -c "psql -q -p $PGPORT -c 'DROP DATABASE IF EXISTS $DB' -c 'CREATE DATABASE $DB OWNER truss_lab'"
  TRUSS_RELAY_LISTEN="$INET:8443" TRUSS_STUN_LISTEN="$INET:3478,$INET:3479" \
    nohup "$WORK/relayserver" >"$WORK/relay.log" 2>&1 & echo $! >"$WORK/relay.pid"
  TRUSS_LISTEN_ADDR="$INET:8080" TRUSS_RELAY_ADDR="tcp://$INET:8443" TRUSS_STUN_ADDR="$INET:3478,$INET:3479" \
    nohup "$WORK/controlserver" >"$WORK/server.log" 2>&1 & echo $! >"$WORK/server.pid"
  for _ in $(seq 1 40); do curl -sf "http://$INET:8080/healthz" >/dev/null && return 0; sleep 0.25; done
  echo "control server did not start"; tail -5 "$WORK/server.log"; exit 1
}

in_ns() { local ns=$1 dir=$2; shift 2; ip netns exec "$ns" env TRUSS_STATE_DIR="$WORK/$dir" TRUSS_SERVER="http://$INET:8080" "$@"; }

path_of() {   # path_of <state dir> <peer name>  -> direct | relay | (empty)
  python3 - "$WORK/$1/status.json" "$2" <<'PY' 2>/dev/null || true
import json, sys
try:
    st = json.load(open(sys.argv[1]))
    for p in st["peers"]:
        if p["name"] == sys.argv[2]:
            print(p["path"])
except Exception:
    pass
PY
}

addr_of() {   # addr_of <state dir> <peer name> -> direct address, if any
  python3 - "$WORK/$1/status.json" "$2" <<'PY' 2>/dev/null || true
import json, sys
try:
    st = json.load(open(sys.argv[1]))
    for p in st["peers"]:
        if p["name"] == sys.argv[2]:
            print(p.get("direct_addr", ""))
except Exception:
    pass
PY
}

json_field() {  # json_field <state dir> <field>
  python3 - "$WORK/$1/status.json" "$2" <<'PY' 2>/dev/null || true
import json, sys
try:
    print(json.load(open(sys.argv[1])).get(sys.argv[2], ""))
except Exception:
    pass
PY
}

now_ms() { echo $(( $(date +%s%N) / 1000000 )); }

# run_scenario <label> <modeA> <modeB> <relay_only 0|1> <run number> <strategy>
run_scenario() {
  local label=$1 modeA=$2 modeB=$3 relay_only=$4 run=$5 strategy=${6:-synchronized}
  [[ -n $ONLY && $label != *"$ONLY"* ]] && return 0
  rm -rf "$WORK/a" "$WORK/b" "$WORK/www"
  build_net "$modeA" "$modeB"
  start_servers
  in_ns lan-a a "$WORK/truss" register --name laptop >/dev/null
  in_ns lan-b b "$WORK/truss" register --name phone  >/dev/null

  local flags=(--poll 2s --punch "$strategy"); (( relay_only )) && flags+=(--relay-only)
  local t0; t0=$(now_ms)
  in_ns lan-a a "$WORK/trussd" "${flags[@]}" >"$WORK/trussd-a.log" 2>&1 & echo $! >"$WORK/trussd-a.pid"
  in_ns lan-b b "$WORK/trussd" "${flags[@]}" >"$WORK/trussd-b.log" 2>&1 & echo $! >"$WORK/trussd-b.pid"

  # wait for the tunnel to carry traffic
  local up=0 i
  for i in $(seq 1 60); do
    if ip netns exec lan-a ping -c1 -W1 100.64.0.2 >/dev/null 2>&1; then up=1; break; fi
  done
  local t_up=$(( $(now_ms) - t0 ))

  # wait for a direct path in both directions (or give up)
  local pa="" pb="" t_direct=""
  for i in $(seq 1 $((WAIT_DIRECT * 2))); do
    pa=$(path_of a phone); pb=$(path_of b laptop)
    if [[ $pa == direct && $pb == direct ]]; then t_direct=$(( $(now_ms) - t0 )); break; fi
    (( relay_only )) && (( i >= 6 )) && break
    sleep 0.5
  done
  pa=$(path_of a phone); pb=$(path_of b laptop)

  # round-trip time over the tunnel
  local rtt="" ; if (( up )); then
    rtt=$(ip netns exec lan-a ping -c 20 -i 0.2 -W 2 100.64.0.2 2>/dev/null | awk -F'/' '/^rtt|^round-trip/ {print $5}')
  fi
  # download speed over the tunnel
  local mbps=""
  if (( up )); then
    mkdir -p "$WORK/www"; head -c 20000000 /dev/urandom >"$WORK/www/big.bin"
    ip netns exec lan-b python3 -m http.server 8000 --bind 100.64.0.2 --directory "$WORK/www" >"$WORK/http.log" 2>&1 & echo $! >"$WORK/http.pid"
    sleep 1
    local bps; bps=$(ip netns exec lan-a curl -s -o /dev/null --max-time 60 -w '%{speed_download}' http://100.64.0.2:8000/big.bin || echo 0)
    mbps=$(python3 -c "print(round(float('${bps:-0}')*8/1e6, 1))")
  fi

  local nat_a nat_b addr_a addr_b; nat_a=$(json_field a nat_mapping); nat_b=$(json_field b nat_mapping)
  addr_a=$(addr_of a phone); addr_b=$(addr_of b laptop)
  if [[ $DEBUG == 1 ]]; then
    echo "  --- debug: direct addresses  A->B ${addr_a:--}   B->A ${addr_b:--}"
    echo "  --- debug: laptop status.json:"; sed 's/^/      /' "$WORK/a/status.json" 2>/dev/null
    echo "  --- debug: ping over the tunnel:"; ip netns exec lan-a ping -c 4 -i 0.3 -W 2 100.64.0.2 2>&1 | sed 's/^/      /'
    echo "  --- debug: laptop log (last 12):"; tail -12 "$WORK/trussd-a.log" | cut -c1-260 | sed 's/^/      /'
    echo "  --- debug: phone log (last 12):";  tail -12 "$WORK/trussd-b.log" | cut -c1-260 | sed 's/^/      /'
    echo "  --- debug: NAT A conntrack (udp):"; ip netns exec nat-a cat /proc/net/nf_conntrack 2>/dev/null | grep udp | cut -c1-200 | head -8 | sed 's/^/      /'
  fi
  printf '  %-44s run %s  A->B:%-7s B->A:%-7s up %5s ms  direct %6s ms  rtt %7s ms  %6s Mbit/s  (nat: A=%s B=%s)\n' \
    "$label" "$run" "${pa:--}" "${pb:--}" "$t_up" "${t_direct:--}" "${rtt:--}" "${mbps:--}" "${nat_a:--}" "${nat_b:--}"
  echo "$label,$strategy,$modeA,$modeB,$relay_only,$run,${pa:-},${pb:-},$up,$t_up,${t_direct:-},${rtt:-},${mbps:-},${nat_a:-},${nat_b:-},${addr_a:-},${addr_b:-}" >>"$CSV"
}

CSV="$RESULTS_DIR/nat-lab-$(date +%Y%m%d-%H%M%S).csv"
echo "scenario,strategy,nat_a,nat_b,relay_only,run,path_a_to_b,path_b_to_a,tunnel_up,ms_to_first_ping,ms_to_direct,rtt_ms_avg,mbit_per_s,detected_nat_a,detected_nat_b,direct_addr_a,direct_addr_b" >"$CSV"

say "Running scenarios ($RUNS run(s) each)"
for r in $(seq 1 "$RUNS"); do
  run_scenario "both cone NATs (synchronized)"        cone      cone      0 "$r" synchronized
  run_scenario "both cone NATs (continuous)"          cone      cone      0 "$r" continuous
  run_scenario "public + cone NAT (synchronized)"     public    cone      0 "$r" synchronized
  run_scenario "public + cone NAT (continuous)"       public    cone      0 "$r" continuous
  run_scenario "cone + symmetric NAT (synchronized)"  cone      symmetric 0 "$r" synchronized
  run_scenario "both symmetric NATs (synchronized)"   symmetric symmetric 0 "$r" synchronized
  run_scenario "both cone, relay forced (baseline)"   cone      cone      1 "$r" synchronized
done

say "Done"
echo "results saved to: $CSV"
echo
column -s, -t "$CSV" | cut -c1-230
