#!/bin/sh
# DNS integration checks for UDP, TCP, and locally generated records.
# Requires dig (BIND).

set -u

DIG_BIN=${DIG_BIN:-dig}
RN_BIN=${RN_BIN:-./rn}
PORT=${PORT:-5354}
UPSTREAM_DNS=${UPSTREAM_DNS:-1.1.1.1}
SPAWN=false
FORWARD=false
IPV6=true
PASS_COUNT=0
FAIL_COUNT=0
TMP_DIR=
RN_PID=

usage() {
  cat <<'USAGE'
Usage: ./test_dns_tcp.sh [--spawn] [--port PORT] [--forward] [--ipv4-only]

  --spawn        Start ./rn with a temporary config; stop it on exit.
  --port PORT    DNS port (default: 5354); without --spawn, test a running rn.
  --forward      Also test forwarding of example.com A over UDP and TCP.
                 Requires a working upstream configured in rn.
  --ipv4-only    Skip ::1 tests when IPv6 loopback is unavailable.

Environment: DIG_BIN=dig RN_BIN=./rn PORT=5354 UPSTREAM_DNS=1.1.1.1
Examples:
  ./test_dns_tcp.sh --spawn
  ./test_dns_tcp.sh --port 53
  ./test_dns_tcp.sh --spawn --port 5355 --forward
USAGE
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --spawn) SPAWN=true; shift ;;
    --forward) FORWARD=true; shift ;;
    --ipv4-only) IPV6=false; shift ;;
    --port)
      if [ "$#" -lt 2 ]; then echo 'Missing value for --port' >&2; exit 2; fi
      PORT=$2
      shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case "$PORT" in
  ''|*[!0-9]*) echo 'PORT must be an integer from 1 to 65535' >&2; exit 2 ;;
esac
if [ "$PORT" -lt 1 ] || [ "$PORT" -gt 65535 ]; then
  echo 'PORT must be an integer from 1 to 65535' >&2
  exit 2
fi

if ! command -v "$DIG_BIN" >/dev/null 2>&1; then
  echo "ERROR: dig not found: $DIG_BIN" >&2
  exit 2
fi
if [ "$SPAWN" = true ] && [ ! -x "$RN_BIN" ]; then
  echo "ERROR: rn binary not executable: $RN_BIN (run make first)" >&2
  exit 2
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/rn-test.XXXXXXXX") || exit 2
cleanup() {
  if [ -n "$RN_PID" ]; then
    kill "$RN_PID" 2>/dev/null || :
    wait "$RN_PID" 2>/dev/null || :
  fi
  if [ -n "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap 'cleanup' 0
trap 'exit 130' 2
trap 'exit 143' 15

TEST_NAME=aia3k4gpibko5f2w36qh3ipuwu.v6.alt
TEST_IP=201:b570:cf40:54ee:9756:dfa0:7da1:f4b5
TEST_REVERSE=5.b.4.f.1.a.d.7.0.a.f.d.6.5.7.9.e.e.4.5.0.4.f.c.0.7.5.b.1.0.2.0.ip6.arpa

pass() {
  printf 'PASS  %s\n' "$1"
  PASS_COUNT=$((PASS_COUNT + 1))
}
fail() {
  printf 'FAIL  %s\n' "$1" >&2
  FAIL_COUNT=$((FAIL_COUNT + 1))
}

# Inspect the answer section, not just dig's exit code; ANY must contain the
# correct locally synthesized record type and value, not an empty NOERROR.
check_record() {
  server=$1
  transport=$2
  name=$3
  query_type=$4
  answer_type=$5
  expected=$6
  description="$server $transport $query_type $name"

  response=$("$DIG_BIN" "@$server" -p "$PORT" "$name" "$query_type" "+$transport" \
    +noall +answer +time=2 +tries=1 2>&1)
  status=$?
  actual=$(printf '%s\n' "$response" | awk -v wanted="$answer_type" \
    'toupper($4)==wanted {print $5; exit}' | sed 's/\.$//')

  if [ "$status" -eq 0 ] && [ "$actual" = "$expected" ]; then
    pass "$description -> $actual"
  else
    fail "$description (expected $answer_type $expected, got ${actual:-<none>}; dig exit=$status)"
    if [ "$status" -ne 0 ]; then
      printf '%s\n' "$response" | sed -n '1,3p' >&2
    fi
  fi
}

check_forward() {
  server=$1
  transport=$2
  description="$server $transport forward example.com A"
  response=$("$DIG_BIN" "@$server" -p "$PORT" example.com A "+$transport" \
    +noall +answer +time=2 +tries=1 2>&1)
  status=$?
  actual=$(printf '%s\n' "$response" | awk 'toupper($4)=="A" {print $5; exit}')
  if [ "$status" -eq 0 ] && [ -n "$actual" ]; then
    pass "$description -> $actual"
  else
    fail "$description (no A record; dig exit=$status)"
    printf '%s\n' "$response" | sed -n '1,3p' >&2
  fi
}

# dig +tcp +keepopen -f sends multiple queries while retaining its TCP socket.
check_keepopen() {
  server=$1
  batch_file="$TMP_DIR/queries.txt"
  printf '@%s -p %s %s AAAA\n' "$server" "$PORT" "$TEST_NAME" > "$batch_file"
  printf '@%s -p %s %s ANY\n' "$server" "$PORT" "$TEST_NAME" >> "$batch_file"
  response=$("$DIG_BIN" +tcp +keepopen +noall +answer +time=2 +tries=1 \
    -f "$batch_file" 2>&1)
  status=$?
  actual=$(printf '%s\n' "$response" | awk 'toupper($4)=="AAAA" {print $5}')
  expected=$(printf '%s\n%s' "$TEST_IP" "$TEST_IP")
  if [ "$status" -eq 0 ] && [ "$actual" = "$expected" ]; then
    pass "$server TCP persistent connection (AAAA followed by ANY)"
  else
    fail "$server TCP persistent connection (expected two AAAA answers; dig exit=$status)"
    printf '%s\n' "$response" | sed -n '1,5p' >&2
  fi
}

if [ "$SPAWN" = true ]; then
  cat > "$TMP_DIR/rn.conf" <<CONF
[server]
port=$PORT
listen_mode=local
[upstreams]
dns=$UPSTREAM_DNS
[logging]
file=$TMP_DIR/rn.log
queries=false
CONF
  "$RN_BIN" -c "$TMP_DIR/rn.conf" > "$TMP_DIR/stdout.log" 2>&1 &
  RN_PID=$!
  ready=false
  for attempt in 1 2 3 4 5 6 7 8; do
    if ! kill -0 "$RN_PID" 2>/dev/null; then break; fi
    observed=$("$DIG_BIN" @127.0.0.1 -p "$PORT" "$TEST_NAME" AAAA \
      +tcp +short +time=1 +tries=1 2>/dev/null)
    if [ "$observed" = "$TEST_IP" ]; then ready=true; break; fi
    sleep 1
  done
  if [ "$ready" != true ]; then
    echo 'ERROR: rn did not answer on TCP; startup log:' >&2
    sed -n '1,50p' "$TMP_DIR/stdout.log" >&2
    exit 1
  fi
fi

printf 'Testing rn at port %s (spawn=%s, forward=%s)\n' "$PORT" "$SPAWN" "$FORWARD"
servers='127.0.0.1'
if [ "$IPV6" = true ]; then servers='127.0.0.1 ::1'; fi

for server in $servers; do
  for transport in notcp tcp; do
    check_record "$server" "$transport" "$TEST_NAME" AAAA AAAA "$TEST_IP"
    check_record "$server" "$transport" "$TEST_NAME" ANY AAAA "$TEST_IP"
    check_record "$server" "$transport" "$TEST_REVERSE" PTR PTR "$TEST_NAME"
    check_record "$server" "$transport" "$TEST_REVERSE" ANY PTR "$TEST_NAME"
  done
  check_keepopen "$server"
done

if [ "$FORWARD" = true ]; then
  check_forward 127.0.0.1 notcp
  check_forward 127.0.0.1 tcp
fi

printf '\nSummary: %s passed, %s failed\n' "$PASS_COUNT" "$FAIL_COUNT"
if [ "$FAIL_COUNT" -ne 0 ]; then exit 1; fi
