#!/usr/bin/env bash
# engine-suricata CI entrypoint.
#
# Runs on GitHub Actions (ubuntu-24.04) from the repository root. It must not be
# run locally. Every check below is a real assertion: there is no
# continue-on-error, skip, retry-until-green, or "|| true" path. A failed build,
# a failed container run, a missing alert field, a truncated payload, a state
# that claims success without a remote HEAD, or a spool write failure that does
# not terminate Suricata all fail this script with a non-zero exit code.
#
# ---------------------------------------------------------------------------
# Contract expected from the developer-owned files (Dockerfile/docker/**/
# src/**/Makefile). These names are asserted here so a mismatch fails loudly
# instead of silently passing:
#
#   * Image build:
#       - `make image` when the Makefile defines an `image:` target, otherwise
#         `docker build --platform linux/amd64 -t engine-suricata:8.0.8
#          -t engine-suricata:latest .`
#       - engine-suricata:8.0.8 and engine-suricata:latest must be the same ID.
#       - Uploader: `make uploader-image` when defined, else a Dockerfile at
#         docker/uploader/Dockerfile, uploader/Dockerfile, or Dockerfile.uploader.
#         The resulting image is engine-suricata-uploader:latest.
#   * Engine runtime:
#       - default image entrypoint passes arguments through to `suricata`;
#         `docker run IMG -V` reports exactly version 8.0.8.
#       - config at /etc/suricata/suricata.yaml; rules can be overridden with
#         `-S`; log dir with `-l`.
#       - spool root from SPOOL_DIR (NSMBIT_SPOOL_DIR accepted as alias).
#         Data-plane layout: $SPOOL_DIR/alerts.jsonl + $SPOOL_DIR/payloads/<sha256>.
#         A control-plane $SPOOL_DIR/.plugin-ready marker is allowed (it is not
#         an alert source; it proves plugin initialization).
#       - evidence source per alert: payload_source=packet (current packet
#         application payload), payload_source=stream (reassembled stream
#         evidence from the stream base, with stream_direction and
#         payload_truncated), or payload_source=none (both empty, no object).
#         The stream cap is configured through EVIDENCE_STREAM_MAX_BYTES and is
#         an unconditional gate: if the setting is ignored or truncation stops
#         working, the stream_limit case fails instead of reporting UNCOVERED.
#       - flow-timeout/state evidence: flow_timeout.pcap proves the alert is
#         raised on the pseudo packet (pkt_src "stream (flow timeout)",
#         pcap_cnt=0) with seg1 + "[N bytes missing]" + seg2 evidence;
#         app_state.pcap proves app-layer STATE_MATCH for DNS (packet evidence)
#         and HTTP (stream evidence); ack_state.pcap proves a client-ACK wire
#         STATE_MATCH (40032 -> 80, to_server, pcap_cnt=7) carrying the
#         to_server request evidence -- a server ACK (to_client) reverse
#         placement is NOT constructed and remains a recorded gap;
#         to_client.pcap proves stream_direction to_client; icmp_no_payload.pcap
#         proves non TCP/UDP hits stay no_payload with no object.
#       - object index from S3_BUCKET/S3_PREFIX (NSMBIT_MINIO_BUCKET/
#         NSMBIT_MINIO_PREFIX accepted as aliases); key = <prefix><sha256>.
#       - plugin is the only alert writer; no EVE/fast/stats/http/dns/tls/flow/
#         fileinfo/anomaly/unified2 data-plane files may appear in the log dir.
#   * Uploader runtime:
#       - reads $SPOOL_DIR, writes $STATE_DIR/upload_state.jsonl, does not edit
#         alerts.jsonl; env family S3_ENDPOINT/S3_BUCKET/S3_PREFIX/
#         S3_ACCESS_KEY/S3_SECRET_KEY/S3_REGION/S3_SECURE/S3_VERIFY/
#         CHECK_REMOTE/DELETE_AFTER_UPLOAD/POLL_INTERVAL/UPLOAD_*;
#       - image is non-root and contains python3 + boto3 (the CI verification
#         client runs inside this image, matching the Zeek uploader family);
#       - uploaded state requires a successful remote HEAD; lost local state
#         must be rebuilt from remote objects without re-uploading.
#
# Synthetic traffic only: every address is RFC 5737 TEST-NET. No real or
# sensitive traffic is used.
# ---------------------------------------------------------------------------
set -euo pipefail
umask 022

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

IMAGE="${IMAGE:-engine-suricata}"
SURICATA_VERSION="${SURICATA_VERSION:-8.0.8}"
ENGINE_IMAGE="${IMAGE}:${SURICATA_VERSION}"
ENGINE_LATEST="${IMAGE}:latest"
UPLOADER_IMAGE="${UPLOADER_IMAGE:-engine-suricata-uploader:latest}"

BUCKET="${S3_BUCKET:-nsmbit-suricata-alerts}"
PREFIX="${S3_PREFIX:-suricata/}"
ACCESS_KEY="testaccess"
SECRET_KEY="testsecret"
WRONG_SECRET="nsmbit-wrong-secret-9f3c2a"
S3_ENDPOINT="http://127.0.0.1:9000"

MINIO_IMAGE="bitnamilegacy/minio:2025.7.23-debian-12-r5@sha256:6dabb4a2088c9a79908de3bc05f4586c23ad2182c8908e7e3acbf61c1467fb20"
CONTAINER_PREFIX="nsmbit-suricata-ci-$$"

OUT="$REPO_ROOT/tests/out"
FIXTURES="$REPO_ROOT/tests/fixtures/generated"
MANIFEST="$FIXTURES/manifest.json"

CONTAINERS=""
# Extra -e arguments for the next run_uploader call (queue/state bounds).
RUN_UPLOADER_EXTRA_ENV=()

fail() {
    echo "::error::$*" >&2
    echo "FAILED: $*" >&2
    exit 1
}

section() {
    printf '\n=== %s ===\n' "$*"
}

add_container() {
    CONTAINERS="$CONTAINERS $1"
}

remove_container() {
    local name="$1"
    if docker inspect "$name" >/dev/null 2>&1; then
        if ! docker rm -f "$name" >/dev/null 2>&1; then
            echo "warning: could not remove container $name" >&2
        fi
    fi
}

stop_container() {
    local name="$1"
    if docker inspect "$name" >/dev/null 2>&1; then
        docker stop -t 10 "$name" >/dev/null
        docker rm "$name" >/dev/null
    fi
}

cleanup() {
    local status=$?
    local name
    if [ "$status" -eq 0 ]; then
        for name in $CONTAINERS; do
            remove_container "$name"
        done
    else
        echo "keeping named containers for post-failure diagnostics" >&2
    fi
    exit "$status"
}
trap cleanup EXIT INT TERM

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

dump_docker_logs() {
    local name="$1"
    if docker inspect "$name" >/dev/null 2>&1; then
        if ! docker logs "$name" >&2; then
            echo "warning: could not read logs for $name" >&2
        fi
    fi
}

dump_docker_logs_tail() {
    local name="$1"
    local lines="$2"
    if docker inspect "$name" >/dev/null 2>&1; then
        if ! docker logs --tail "$lines" "$name"; then
            echo "warning: could not read logs for $name" >&2
        fi
    fi
}

assert_file_contains() {
    local path="$1"
    local pattern="$2"
    local message="$3"
    if ! grep -Eiq -- "$pattern" "$path"; then
        cat "$path" >&2
        fail "$message"
    fi
}

assert_no_alert_lines() {
    local path="$1"
    local label="$2"
    local count=0
    if [ -f "$path" ]; then
        count="$(awk 'NF { count++ } END { print count + 0 }' "$path")"
    fi
    [ "$count" -eq 0 ] || {
        cat "$path" >&2
        fail "$label: expected zero alert lines, found $count"
    }
    printf '%s: zero alert lines\n' "$label"
}

assert_container_running() {
    local name="$1"
    local running
    running="$(docker inspect --format '{{.State.Running}}' "$name" 2>/dev/null || printf 'missing')"
    [ "$running" = "true" ] || fail "container $name is not running (state: $running)"
}

# ---------------------------------------------------------------------------
section "Check required tools"
for tool in docker make python3 curl sha256sum timeout awk grep sudo; do
    require_cmd "$tool"
done
sudo -n true || fail "passwordless sudo is required to make non-root spool files readable for host-side verification"
docker version
python3 --version
make --version | head -n 1

rm -rf "$OUT"
mkdir -p "$OUT" "$FIXTURES"
chmod -R 0777 "$OUT"

# ---------------------------------------------------------------------------
section "Build engine image (${ENGINE_IMAGE} and ${ENGINE_LATEST})"
if [ -f Makefile ] && grep -Eq '^image:' Makefile; then
    make image
else
    [ -f Dockerfile ] || fail "Dockerfile is missing; cannot build ${ENGINE_IMAGE}"
    docker build --pull --platform linux/amd64 \
        -t "$ENGINE_IMAGE" -t "$ENGINE_LATEST" .
fi

docker image inspect "$ENGINE_IMAGE" >/dev/null
docker image inspect "$ENGINE_LATEST" >/dev/null
engine_id="$(docker image inspect --format '{{.Id}}' "$ENGINE_IMAGE")"
latest_id="$(docker image inspect --format '{{.Id}}' "$ENGINE_LATEST")"
[ -n "$engine_id" ] || fail "empty image ID for ${ENGINE_IMAGE}"
[ "$engine_id" = "$latest_id" ] || fail \
    "${ENGINE_IMAGE} and ${ENGINE_LATEST} point to different images: ${engine_id} vs ${latest_id}"
engine_arch="$(docker image inspect --format '{{.Architecture}}' "$ENGINE_IMAGE")"
[ "$engine_arch" = "amd64" ] || fail "engine image architecture is ${engine_arch}, expected amd64"
printf 'engine image ID (both tags): %s\n' "$engine_id"
printf 'engine architecture: %s\n' "$engine_arch"
docker image ls "$IMAGE"

section "Build uploader image (${UPLOADER_IMAGE})"
if [ -f Makefile ] && grep -Eq '^uploader-image:' Makefile; then
    make uploader-image
elif [ -f docker/uploader/Dockerfile ]; then
    docker build --pull --platform linux/amd64 -t "$UPLOADER_IMAGE" docker/uploader
elif [ -f uploader/Dockerfile ]; then
    docker build --pull --platform linux/amd64 -t "$UPLOADER_IMAGE" uploader
elif [ -f Dockerfile.uploader ]; then
    docker build --pull --platform linux/amd64 -f Dockerfile.uploader -t "$UPLOADER_IMAGE" .
else
    fail "uploader Dockerfile is missing (checked docker/uploader/Dockerfile, uploader/Dockerfile, Dockerfile.uploader)"
fi
docker image inspect "$UPLOADER_IMAGE" >/dev/null
uploader_arch="$(docker image inspect --format '{{.Architecture}}' "$UPLOADER_IMAGE")"
[ "$uploader_arch" = "amd64" ] || fail "uploader image architecture is ${uploader_arch}, expected amd64"
uploader_user="$(docker image inspect --format '{{.Config.User}}' "$UPLOADER_IMAGE")"
[ -n "$uploader_user" ] || fail "uploader image must run as a non-root user (USER is empty)"
if [ "$uploader_user" = "root" ] || [ "$uploader_user" = "0" ]; then
    fail "uploader image must not run as root (USER=${uploader_user})"
fi
if ! docker run --rm --entrypoint python3 "$UPLOADER_IMAGE" -c \
    'import os,sys; print("uid", os.getuid()); sys.exit(0 if os.getuid() != 0 else 1)'; then
    fail "uploader image must run as a non-root user at runtime"
fi
uploader_env="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$UPLOADER_IMAGE")"
if printf '%s\n' "$uploader_env" | grep -Eq '^(S3_ACCESS_KEY|S3_SECRET_KEY)='; then
    fail "uploader image must not bake S3 credentials into ENV"
fi

section "Assert suricata -V reports exactly ${SURICATA_VERSION} through the image entrypoint"
if ! version_output="$(docker run --rm "$ENGINE_IMAGE" -V 2>&1)"; then
    printf '%s\n' "$version_output" >&2
    fail "docker run ${ENGINE_IMAGE} -V exited non-zero"
fi
printf '%s\n' "$version_output"
version_pattern="(^|[^0-9])${SURICATA_VERSION//./[.]}([^0-9]|$)"
printf '%s\n' "$version_output" | grep -Eq -- "$version_pattern" \
    || fail "suricata -V does not report the exact version ${SURICATA_VERSION}"
if ! binary_version="$(docker run --rm --entrypoint suricata "$ENGINE_IMAGE" -V 2>&1)"; then
    printf '%s\n' "$binary_version" >&2
    fail "docker run --entrypoint suricata ${ENGINE_IMAGE} -V exited non-zero"
fi
printf '%s\n' "$binary_version" | grep -Eq -- "$version_pattern" \
    || fail "suricata binary -V does not report the exact version ${SURICATA_VERSION}"

if ! docker run --rm --entrypoint /bin/sh "$ENGINE_IMAGE" -c \
    'test -f /etc/suricata/suricata.yaml'; then
    fail "expected /etc/suricata/suricata.yaml in ${ENGINE_IMAGE}"
fi

section "Assert uploader image provides python3 + boto3 (CI MinIO client contract)"
if ! docker run --rm --entrypoint python3 "$UPLOADER_IMAGE" -c \
    'import boto3, sys; print(sys.version.split()[0], boto3.__version__)'; then
    fail "uploader image must include python3 and boto3 for MinIO verification"
fi

# ---------------------------------------------------------------------------
section "Uploader startup contract: importable module, bounded state, config rejection"
# These run before the expensive engine/MinIO scenarios so an unstartable
# uploader fails in seconds instead of waiting for a state timeout.
bounded_dir="$OUT/bounded-state"
rm -rf "$bounded_dir"
mkdir -p "$bounded_dir"
chmod 0777 "$bounded_dir"
docker run --rm --network none \
    -v "$REPO_ROOT/tests:/tests:ro" \
    -v "$OUT:/out" \
    --entrypoint python3 "$UPLOADER_IMAGE" \
    /tests/verify_bounded_state.py \
    --uploader /usr/local/bin/nsmbit-suricata-uploader \
    --workdir /out/bounded-state

section "Uploader queue bounds, backpressure and fair rotation (real classes)"
queues_dir="$OUT/uploader-queues"
rm -rf "$queues_dir"
mkdir -p "$queues_dir"
chmod 0777 "$queues_dir"
docker run --rm --network none \
    -v "$REPO_ROOT/tests:/tests:ro" \
    -v "$OUT:/out" \
    --entrypoint python3 "$UPLOADER_IMAGE" \
    /tests/verify_uploader_queues.py \
    --uploader /usr/local/bin/nsmbit-suricata-uploader \
    --workdir /out/uploader-queues

section "Fault injection: CHECK_REMOTE=false with DELETE_AFTER_UPLOAD=true is rejected"
combo_dir="$OUT/failure-config-combo"
rm -rf "$combo_dir"
mkdir -p "$combo_dir/spool" "$combo_dir/state"
chmod -R 0777 "$combo_dir"
combo_rc=0
if timeout 60 docker run --rm --network none \
    -v "$combo_dir/spool:/spool:ro" \
    -v "$combo_dir/state:/state" \
    -e SPOOL_DIR=/spool -e STATE_DIR=/state \
    -e S3_ENDPOINT="$S3_ENDPOINT" -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    -e S3_ACCESS_KEY="$ACCESS_KEY" -e S3_SECRET_KEY="$SECRET_KEY" \
    -e CHECK_REMOTE=false -e DELETE_AFTER_UPLOAD=true \
    "$UPLOADER_IMAGE" >"$combo_dir/stdout.log" 2>"$combo_dir/stderr.log"; then
    combo_rc=0
else
    combo_rc=$?
fi
cat "$combo_dir/stdout.log" "$combo_dir/stderr.log"
[ "$combo_rc" -ne 0 ] || fail \
    "uploader started with CHECK_REMOTE=false and DELETE_AFTER_UPLOAD=true; the combination must be rejected"
# Require the explicit configuration diagnosis, not merely any non-zero exit:
# a crash such as an import error also exits non-zero but is not a rejection.
assert_file_contains "$combo_dir/stderr.log" "CHECK_REMOTE=false" \
    "config rejection does not identify CHECK_REMOTE=false"
assert_file_contains "$combo_dir/stderr.log" "DELETE_AFTER_UPLOAD=true" \
    "config rejection does not identify DELETE_AFTER_UPLOAD=true"
assert_file_contains "$combo_dir/stderr.log" "not allowed|configuration error" \
    "CHECK_REMOTE=false/DELETE_AFTER_UPLOAD=true was not rejected as a configuration error"
[ ! -e "$combo_dir/state/upload_state.jsonl" ] || fail \
    "uploader created state before rejecting the invalid CHECK_REMOTE/DELETE_AFTER_UPLOAD combination"
printf 'config-combo exit code: %s\n' "$combo_rc"

section "Fault injection: unwritable STATE_DIR is rejected at startup"
state_ro="$OUT/failure-state-readonly"
rm -rf "$state_ro"
mkdir -p "$state_ro/spool" "$state_ro/state"
chmod -R 0777 "$state_ro"
chmod 0555 "$state_ro/state"
state_ro_rc=0
if timeout 60 docker run --rm --network none \
    -v "$state_ro/spool:/spool:ro" \
    -v "$state_ro/state:/state" \
    -e SPOOL_DIR=/spool -e STATE_DIR=/state \
    -e S3_ENDPOINT="$S3_ENDPOINT" -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    -e S3_ACCESS_KEY="$ACCESS_KEY" -e S3_SECRET_KEY="$SECRET_KEY" \
    -e CHECK_REMOTE=true -e DELETE_AFTER_UPLOAD=false \
    "$UPLOADER_IMAGE" >"$state_ro/stdout.log" 2>"$state_ro/stderr.log"; then
    state_ro_rc=0
else
    state_ro_rc=$?
fi
cat "$state_ro/stdout.log" "$state_ro/stderr.log"
[ "$state_ro_rc" -ne 0 ] || fail "uploader started with an unwritable STATE_DIR (expected non-zero exit)"
assert_file_contains "$state_ro/stderr.log" "STATE_DIR|state directory|/state" \
    "unwritable-state failure does not identify the state directory"
assert_file_contains "$state_ro/stderr.log" "not writable|permission|denied|read-only" \
    "unwritable-state failure does not identify the write problem"
[ ! -e "$state_ro/state/upload_state.jsonl" ] || fail \
    "uploader created state in a directory it could not write"
printf 'unwritable-state exit code: %s\n' "$state_ro_rc"

# ---------------------------------------------------------------------------
section "Generate deterministic TEST-NET fixtures (pcaps, rules, manifest)"
python3 tests/fixtures/make_fixtures.py "$FIXTURES"
[ -s "$MANIFEST" ] || fail "fixture manifest is missing"
for pcap in basic stream stream_limit stream_limit_after_cap flow_timeout app_state ack_state to_client icmp_no_payload jumbo stress stress_workers negative; do
    [ -s "$FIXTURES/$pcap.pcap" ] || fail "fixture pcap is missing: $pcap.pcap"
done
[ -s "$FIXTURES/rules.rules" ] || fail "fixture rules are missing"

section "Validate Suricata configuration and plugin loading (-T)"
mkdir -p "$OUT/configcheck/spool" "$OUT/configcheck/logs"
chmod -R 0777 "$OUT/configcheck"
if ! timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$OUT/configcheck/spool:/spool" \
    -v "$OUT/configcheck/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e NSMBIT_MINIO_BUCKET="$BUCKET" \
    -e S3_PREFIX="$PREFIX" -e NSMBIT_MINIO_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -T -c /etc/suricata/suricata.yaml -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$OUT/configcheck/output.log" 2>&1; then
    cat "$OUT/configcheck/output.log" >&2
    fail "suricata -T failed; config/rules/plugin could not be loaded"
fi
cat "$OUT/configcheck/output.log"
assert_file_contains "$OUT/configcheck/output.log" "successfully loaded" \
    "suricata -T did not report that the configuration was successfully loaded"

# ---------------------------------------------------------------------------
run_engine_case() {
    local case_name="$1"
    shift
    local pcap_name="${case_name}.pcap"
    local docker_args=()
    local suricata_args=()
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --pcap)
                [ -n "${2:-}" ] || fail "run_engine_case ${case_name}: --pcap needs a value"
                pcap_name="$2"
                shift 2
                ;;
            --docker-env)
                [ -n "${2:-}" ] || fail "run_engine_case ${case_name}: --docker-env needs a value"
                docker_args+=(-e "$2")
                shift 2
                ;;
            --suricata-arg)
                [ -n "${2:-}" ] || fail "run_engine_case ${case_name}: --suricata-arg needs a value"
                suricata_args+=("$2")
                shift 2
                ;;
            *)
                fail "run_engine_case ${case_name}: unknown argument '$1'"
                ;;
        esac
    done
    local dir="$OUT/engine-$case_name"
    rm -rf "$dir"
    mkdir -p "$dir/spool" "$dir/logs"
    chmod -R 0777 "$dir"

    section "Run engine pcap case: $case_name (${pcap_name})"
    add_container "${CONTAINER_PREFIX}-engine-${case_name}"
    local rc=0
    if timeout 600 docker run --rm --network none \
        --name "${CONTAINER_PREFIX}-engine-${case_name}" \
        -v "$FIXTURES:/fixtures:ro" \
        -v "$dir/spool:/spool" \
        -v "$dir/logs:/var/log/suricata" \
        -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
        -e S3_BUCKET="$BUCKET" -e NSMBIT_MINIO_BUCKET="$BUCKET" \
        -e S3_PREFIX="$PREFIX" -e NSMBIT_MINIO_PREFIX="$PREFIX" \
        "${docker_args[@]}" \
        "$ENGINE_IMAGE" -r "/fixtures/${pcap_name}" \
        -S /fixtures/rules.rules \
        -l /var/log/suricata \
        "${suricata_args[@]}" \
        >"$dir/stdout.log" 2>"$dir/stderr.log"; then
        :
    else
        rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        cat "$dir/stdout.log" "$dir/stderr.log" >&2
        fail "engine pcap case '${case_name}' exited with code ${rc}"
    fi
    cat "$dir/stdout.log" "$dir/stderr.log"

    # The image runs as UID 10001; the host verifier needs read access to the
    # test artifacts only.  This does not alter the engine-written bytes.
    sudo chmod -R a+rX "$dir/spool" "$dir/logs"

    python3 tests/verify_alerts.py \
        --case "$case_name" \
        --spool "$dir/spool" \
        --logdir "$dir/logs" \
        --manifest "$MANIFEST" \
        --bucket "$BUCKET" \
        --prefix "$PREFIX"
}

# Runtime direction="unknown" gap: Suricata creates a flow for every IP packet
# and ARP has no alert rule protocol, so no deterministic pcap can produce an
# alert on a packet with p->flow == NULL.  Assert the contract statically (the
# no-flow branch must write "unknown", never a default to_client) and record
# the runtime gap explicitly instead of pretending it is covered.
section "Static contract: no-flow alerts must report direction=unknown"
grep -Fq 'JbSetStringOrDie(js, "direction", "unknown")' src/plugin/nsmbit_alert_logger.c \
    || fail "plugin no-flow alert branch no longer writes direction=unknown"
grep -Fq 'JbSetUintOrDie(js, "flow_id", 0)' src/plugin/nsmbit_alert_logger.c \
    || fail "plugin no-flow alert branch no longer writes flow_id=0"
grep -Fq 'if (to_server == to_client)' src/plugin/nsmbit_alert_logger.c \
    || fail "plugin no longer refuses to fabricate a stream direction when flowflags are ambiguous"

section "Static contract: startup tail scan and stream cap are hard bounds"
grep -Fq '#define NSMBIT_TAIL_SCAN_BLOCK 65536U' src/plugin/nsmbit_alert_logger.c \
    || fail "startup tail scan no longer uses a fixed-size block"
grep -Fq 'malloc(block_size)' src/plugin/nsmbit_alert_logger.c \
    || fail "startup tail scan no longer allocates only the fixed block"
if grep -Eq 'malloc\((st\.st_size|bytes|\(size_t\)bytes)\)' src/plugin/nsmbit_alert_logger.c; then
    fail "startup tail scan appears to allocate the whole alerts.jsonl size"
fi
grep -Fq '#define NSMBIT_MAX_STREAM_MAX_BYTES (16ULL * 1024ULL * 1024ULL)' src/plugin/nsmbit_alert_logger.c \
    || fail "stream evidence hard cap is missing or changed"
grep -Fq 'if ((uint64_t)value > NSMBIT_MAX_STREAM_MAX_BYTES)' src/plugin/nsmbit_alert_logger.c \
    || fail "stream evidence cap is parsed but not rejected above the hard maximum"
printf 'static bounds: tail scan block + 16 MiB stream cap verified in source\n'

cat >"$OUT/coverage-gaps.txt" <<'EOF'
Runtime coverage gap 1: direction=unknown
  Requirement: an alert on a packet with no flow must report direction=unknown
  (not a default to_client).
  Why uncovered: Suricata creates a flow for every IP packet and ARP has no
  alert rule protocol, so no deterministic pcap can produce p->flow == NULL.
  What is covered: ci.sh statically asserts the plugin no-flow branch writes
  direction=unknown and flow_id=0, and that it refuses to fabricate a stream
  direction when both/neither flowflags are set.  Any runtime regression in
  those branches is not observable by this suite and must be flagged by review
  before acceptance.

Client-ACK STATE_MATCH (P1 #11): ack_state.pcap is a hard gate, not a skip
  Requirement: an HTTP app-layer STATE_MATCH must store the inspected
  to_server request stream, with match_type=state and request method/URI
  evidence, never the response/None.
  What is covered: ack_state.pcap sends the request, a server ACK, a response
  with a distinct token, then the client ACK.  In this fixture Suricata raises
  the STATE_MATCH on the client ACK: a wire packet 40032 -> 80,
  direction=to_server, pcap_cnt=7, after the request/response exchange.
  verify_alerts.py requires exactly that wire client-ACK placement,
  payload_source=stream, stream_direction=to_server, and the exact request
  bytes (response token absent).  If Suricata places the alert on the request
  packet, the server ACK, or the flow-timeout pseudo packet, the case FAILS
  with an explicit placement message; it is never reported as covered.

Server-ACK reverse-direction STATE_MATCH (P1 #11 residual risk): NOT covered
  Requirement from the original risk: an HTTP request parsed while a server
  ACK (to_client packet) advances the client stream must still store the
  inspected to_server request stream.
  What is NOT covered: this suite never constructs or verifies a STATE_MATCH
  raised on a to_client server ACK.  ack_state.pcap only produces the
  client-ACK placement above, where direction=to_server equals
  stream_direction=to_server; the "alert packet direction disagrees with the
  inspected stream direction" path is untested.
  server ACK (to_client) 反向触发 STATE_MATCH 未构造/未验证；#11 残余风险，不得宣称已证明.
  A future fixture must add a real server-ACK placement before this can be
  claimed.

Runtime/documented gap 3: spool-root crash temp files
  The plugin cleans only payloads/.tmp-<pid>-<seq> on startup.  Spool-root
  .tmp-* (used for .plugin-ready) and .write-probe-* files left by SIGKILL are
  still not cleaned (issue #7 residual).  ci.sh covers payloads temp cleanup
  and preservation of non-matching files; it does not claim root cleanup.

Runtime/documented gap 4: peak RSS is not measured
  Startup tail cleanup uses a fixed 64 KiB block (statically asserted) and a
  >20 MiB alerts.jsonl startup case proves it starts and preserves history.
  Peak RSS/memory-ceiling measurement is not performed in this CI; an RSS
  regression that still fits the runner would not be detected here.

D-094 field status: ack_state requires match_type=state on the client-ACK
  alert.  This suite does not assert pseudo/fallback/gap_reason/
  truncated_reason values for every case; those remain acceptance review
  items and are not silently treated as verified.

Not an engine-CI responsibility: deployment retention (bucket lifecycle/WORM,
disk quotas, state rotation) and 1G throughput.  The workflow never prunes
spool/state/MinIO objects; operators own retention.
EOF
printf 'recorded runtime coverage gaps (direction=unknown, client-ACK placement + uncovered server-ACK reverse STATE_MATCH, spool-root temp, RSS)\n'

run_engine_case basic
run_engine_case stream
# Stream-evidence cap is a required, unconditional gate.  If the plugin stops
# honoring EVIDENCE_STREAM_MAX_BYTES (or stops truncating), this case stores
# the full 1024-byte stream and verify_alerts.py fails; there is no
# "UNCOVERED then green" branch.
STREAM_LIMIT_BYTES="$(python3 -c \
    'import json, sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["cases"]["stream_limit"]["stream_limit"]["limit"])' \
    "$MANIFEST")"
[ -n "$STREAM_LIMIT_BYTES" ] || fail "stream_limit cap is missing from the fixture manifest"
run_engine_case stream_limit --docker-env "EVIDENCE_STREAM_MAX_BYTES=${STREAM_LIMIT_BYTES}"
# Stream evidence is a capped window, not a token locator.  This case puts the
# rule token after the cap: detection still matches the full stream, but the
# stored prefix must omit the token and set payload_truncated=true.
run_engine_case stream_limit_after_cap --docker-env "EVIDENCE_STREAM_MAX_BYTES=${STREAM_LIMIT_BYTES}"
# P1 #5: flow-timeout pseudo packet (ACKed short flow with a permanent gap) and
# app-layer STATE_MATCH (DNS packet evidence, HTTP stream evidence).
run_engine_case flow_timeout
run_engine_case app_state
# P1 #11: client-ACK app-layer STATE_MATCH.  In this fixture Suricata raises
# the STATE_MATCH on the client ACK (wire 40032 -> 80, direction=to_server,
# pcap_cnt=7) after the request/response exchange; the verifier requires that
# exact wire placement plus the inspected to_server request stream with
# match_type=state.  If the alert lands elsewhere (request packet, server ACK,
# or flow-timeout pseudo packet) this case fails (no silent pass).
# The server ACK (to_client) reverse-direction STATE_MATCH is NOT constructed or
# verified here; it is recorded in coverage-gaps as P1 #11 residual risk.
# This case runs after the uploader fault-injection evidence so a placement
# regression in the client-ACK fixture does not hide the uploader results;
# it is still a hard gate that fails the whole run.
# P1 #6: to_client direction must use the server stream and report to_client.
run_engine_case to_client
# P1 #9: non TCP/UDP hit must be no_payload with no object, even with bytes.
# No payload object is written, so there is nothing for the MinIO phase to
# upload for these event ids; the verifier also asserts the payloads dir stays
# empty and the alert omits every object index field.
run_engine_case icmp_no_payload
run_engine_case jumbo
run_engine_case stress
# P2 #10: force more than one FlowWorker thread so alerts are written
# concurrently and the plugin's mutex-protected JSONL/fsync path is exercised.
run_engine_case stress_workers \
    --suricata-arg --runmode --suricata-arg autofp \
    --suricata-arg --set --suricata-arg threading.detect-thread-ratio=2
run_engine_case negative

section "Fault injection: EVIDENCE_STREAM_MAX_BYTES above the 16 MiB hard cap is rejected"
cap_reject_dir="$OUT/cap-limit-reject"
rm -rf "$cap_reject_dir"
mkdir -p "$cap_reject_dir/spool" "$cap_reject_dir/logs"
chmod -R 0777 "$cap_reject_dir"
cap_reject_rc=0
if timeout 120 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$cap_reject_dir/spool:/spool" \
    -v "$cap_reject_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    -e EVIDENCE_STREAM_MAX_BYTES=16777217 \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$cap_reject_dir/stdout.log" 2>"$cap_reject_dir/stderr.log"; then
    cap_reject_rc=0
else
    cap_reject_rc=$?
fi
cat "$cap_reject_dir/stdout.log" "$cap_reject_dir/stderr.log"
[ "$cap_reject_rc" -ne 0 ] || fail \
    "engine started with EVIDENCE_STREAM_MAX_BYTES=16777217; the 16 MiB hard cap is ignored"
assert_file_contains "$cap_reject_dir/stderr.log" "must be <= 16777216" \
    "rejection does not identify the 16 MiB EVIDENCE_STREAM_MAX_BYTES bound"
printf 'stream cap rejection exit code: %s\n' "$cap_reject_rc"

section "Boundary: EVIDENCE_STREAM_MAX_BYTES=16777216 (exactly 16 MiB) is accepted"
cap_ok_dir="$OUT/cap-limit-boundary"
rm -rf "$cap_ok_dir"
mkdir -p "$cap_ok_dir/spool" "$cap_ok_dir/logs"
chmod -R 0777 "$cap_ok_dir"
cap_ok_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$cap_ok_dir/spool:/spool" \
    -v "$cap_ok_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    -e EVIDENCE_STREAM_MAX_BYTES=16777216 \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$cap_ok_dir/stdout.log" 2>"$cap_ok_dir/stderr.log"; then
    cap_ok_rc=0
else
    cap_ok_rc=$?
fi
cat "$cap_ok_dir/stdout.log" "$cap_ok_dir/stderr.log"
[ "$cap_ok_rc" -eq 0 ] || fail \
    "engine rejected EVIDENCE_STREAM_MAX_BYTES=16777216, the documented hard maximum"
printf 'stream cap boundary: 16 MiB accepted\n'

section "Fault injection: crash-left payload .tmp-* cleanup preserves non-owned files"
temp_dir="$OUT/temp-cleanup"
rm -rf "$temp_dir"
mkdir -p "$temp_dir/spool/payloads" "$temp_dir/logs"
chmod -R 0777 "$temp_dir"
printf '%s' 'stale-own-temp' > "$temp_dir/spool/payloads/.tmp-999-1"
printf '%s' 'other-tool-temp' > "$temp_dir/spool/payloads/.tmp-abc-1"
printf '%s' 'unrelated-file' > "$temp_dir/spool/payloads/keep.bin"
valid_content='preserved-content-addressed-object'
valid_sha="$(printf '%s' "$valid_content" | sha256sum | awk '{print $1}')"
printf '%s' "$valid_content" > "$temp_dir/spool/payloads/$valid_sha"
temp_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$temp_dir/spool:/spool" \
    -v "$temp_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$temp_dir/stdout.log" 2>"$temp_dir/stderr.log"; then
    temp_rc=0
else
    temp_rc=$?
fi
cat "$temp_dir/stdout.log" "$temp_dir/stderr.log"
[ "$temp_rc" -eq 0 ] || fail "engine failed while cleaning stale payload temp files (exit $temp_rc)"
sudo chmod -R a+rX "$temp_dir/spool" "$temp_dir/logs"
python3 tests/verify_temp_cleanup.py \
    --spool "$temp_dir/spool" \
    --removed .tmp-999-1 \
    --preserved .tmp-abc-1 \
    --preserved keep.bin \
    --preserved "$valid_sha"

section "Fault injection: large alerts.jsonl startup is block-bounded and preserves history"
large_dir="$OUT/large-alert-tail"
rm -rf "$large_dir"
mkdir -p "$large_dir/spool/payloads" "$large_dir/logs" "$large_dir/seed"
chmod -R 0777 "$large_dir"
python3 tests/make_large_alerts.py \
    --out "$large_dir/seed/expected.jsonl" \
    --complete-count 200000
python3 tests/make_large_alerts.py \
    --out "$large_dir/spool/alerts.jsonl" \
    --complete-count 200000 --partial
large_bytes="$(stat -c %s "$large_dir/spool/alerts.jsonl")"
[ "$large_bytes" -gt 10485760 ] || fail \
    "large alerts fixture is only ${large_bytes} bytes; it must exceed 10 MiB to exercise a bounded startup scan"
chmod 0666 "$large_dir/spool/alerts.jsonl"
large_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$large_dir/spool:/spool" \
    -v "$large_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$large_dir/stdout.log" 2>"$large_dir/stderr.log"; then
    large_rc=0
else
    large_rc=$?
fi
cat "$large_dir/stdout.log" "$large_dir/stderr.log"
[ "$large_rc" -eq 0 ] || fail \
    "engine failed while cleaning a large alerts.jsonl tail (exit $large_rc); startup read is not bounded"
sudo chmod -R a+rX "$large_dir/spool" "$large_dir/logs"
python3 tests/verify_tail_cleanup.py \
    --spool "$large_dir/spool" \
    --expected-complete "$large_dir/seed/expected.jsonl"
printf 'large alerts startup: %s bytes scanned in bounded blocks, complete history preserved\n' "$large_bytes"

# Deployment-side retention is a prerequisite, not something this CI performs:
# spool files, upload_state.jsonl and MinIO objects are never pruned here.
# Operators own retention (bucket lifecycle/WORM, disk quotas, state rotation)
# and must confirm it before accepting this engine.  Automatic cleanup would
# hide missing-payload and replay defects that the fault-injection cases below
# intentionally preserve.

BASIC_SPOOL="$OUT/engine-basic/spool"
BASIC_ALERTS="$BASIC_SPOOL/alerts.jsonl"
[ -s "$BASIC_ALERTS" ] || fail "basic scenario produced no alerts.jsonl"
ALERTS_SHA_BEFORE="$(sha256sum "$BASIC_ALERTS" | awk '{print $1}')"
printf 'alerts.jsonl sha256 before uploader: %s\n' "$ALERTS_SHA_BEFORE"
# The uploader only needs read access in deployment; make the CI artifacts
# readable by the host checks and the non-root uploader UID without changing
# the engine-written bytes.
sudo chmod -R a+rX "$BASIC_SPOOL"

# ---------------------------------------------------------------------------
section "Fault injection: read-only spool makes Suricata exit non-zero"
readonly_dir="$OUT/failure-readonly-spool"
rm -rf "$readonly_dir"
mkdir -p "$readonly_dir/spool" "$readonly_dir/logs"
chmod -R 0777 "$readonly_dir"
chmod 0555 "$readonly_dir/spool"
readonly_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$readonly_dir/spool:/spool:ro" \
    -v "$readonly_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/basic.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$readonly_dir/stdout.log" 2>"$readonly_dir/stderr.log"; then
    readonly_rc=0
else
    readonly_rc=$?
fi
cat "$readonly_dir/stdout.log" "$readonly_dir/stderr.log"
[ "$readonly_rc" -ne 0 ] || fail "engine exited 0 with a read-only spool; write failure was swallowed"
[ -s "$readonly_dir/stderr.log" ] || fail "read-only spool failure produced no stderr diagnostic"
assert_no_alert_lines "$readonly_dir/spool/alerts.jsonl" "read-only spool"
printf 'read-only spool exit code: %s\n' "$readonly_rc"

section "Plugin self-check: Suricata exits non-zero directly on a read-only spool"
plugin_ro_rc=0
if timeout 300 docker run --rm --network none --entrypoint suricata \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$readonly_dir/spool:/spool:ro" \
    -v "$readonly_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/basic.pcap \
    -c /etc/suricata/suricata.yaml -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$readonly_dir/plugin-direct.stdout.log" 2>"$readonly_dir/plugin-direct.stderr.log"; then
    plugin_ro_rc=0
else
    plugin_ro_rc=$?
fi
cat "$readonly_dir/plugin-direct.stdout.log" "$readonly_dir/plugin-direct.stderr.log"
[ "$plugin_ro_rc" -ne 0 ] || fail "plugin started with a read-only spool; self-check did not abort"
[ -s "$readonly_dir/plugin-direct.stderr.log" ] || fail "plugin read-only failure produced no stderr"
assert_file_contains "$readonly_dir/plugin-direct.stderr.log" "spool|writ|permission|read-only" \
    "plugin read-only stderr does not identify the spool write failure"
assert_no_alert_lines "$readonly_dir/spool/alerts.jsonl" "plugin read-only spool"
printf 'plugin direct read-only exit code: %s\n' "$plugin_ro_rc"

section "Fault injection: full spool makes Suricata exit non-zero without publishing a locator"
full_dir="$OUT/failure-full-spool"
full_name="${CONTAINER_PREFIX}-full-spool"
rm -rf "$full_dir"
mkdir -p "$full_dir/logs" "$full_dir/spool-copy"
chmod -R 0777 "$full_dir"
add_container "$full_name"
full_rc=0
# A 4 KiB tmpfs cannot hold the 6000-byte jumbo payload.  Because a container
# tmpfs disappears when the container exits, this one case runs the same
# suricata binary through /bin/sh and copies the tiny spool diagnostics to a
# host bind mount before exiting with Suricata's real status.  The normal
# scenarios above exercise the image's default entrypoint.
full_shell='suricata "$@"; rc=$?; printf "%s\n" "$rc" > /spool-copy/exit-code.txt; if [ -f /spool/alerts.jsonl ]; then cp /spool/alerts.jsonl /spool-copy/alerts.jsonl && chmod 0644 /spool-copy/alerts.jsonl || printf "cp-failed\n" > /spool-copy/copy-error.txt; fi; if [ -d /spool/payloads ]; then find /spool/payloads -maxdepth 1 -type f -printf "%f %s\n" > /spool-copy/payloads.txt || printf "find-failed\n" > /spool-copy/copy-error.txt; fi; exit "$rc"'
if timeout 300 docker run --rm --name "$full_name" --network none \
    --tmpfs /spool:rw,size=4096,mode=1777 \
    --entrypoint /bin/sh \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$full_dir/logs:/var/log/suricata" \
    -v "$full_dir/spool-copy:/spool-copy" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -c "$full_shell" sh -r /fixtures/jumbo.pcap \
    -c /etc/suricata/suricata.yaml -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$full_dir/stdout.log" 2>"$full_dir/stderr.log"; then
    full_rc=0
else
    full_rc=$?
fi
cat "$full_dir/stdout.log" "$full_dir/stderr.log"
[ "$full_rc" -ne 0 ] || fail "engine exited 0 with a full spool; write failure was swallowed"
[ "$full_rc" -ne 127 ] || fail "could not execute /bin/sh or suricata in the full-spool test"
[ -s "$full_dir/stderr.log" ] || fail "full-spool failure produced no stderr diagnostic"
[ -s "$full_dir/spool-copy/exit-code.txt" ] || fail "full-spool wrapper did not record an exit code"
[ "$(cat "$full_dir/spool-copy/exit-code.txt")" = "$full_rc" ] || fail \
    "full-spool wrapper exit code does not match Suricata's status"
if [ -s "$full_dir/spool-copy/copy-error.txt" ]; then
    cat "$full_dir/spool-copy/copy-error.txt" >&2
    fail "full-spool wrapper could not copy alerts.jsonl for inspection"
fi
assert_no_alert_lines "$full_dir/spool-copy/alerts.jsonl" "full spool"
if [ -s "$full_dir/spool-copy/payloads.txt" ]; then
    cat "$full_dir/spool-copy/payloads.txt" >&2
    fail "full spool persisted a partial payload object"
fi
printf 'full-spool exit code: %s\n' "$full_rc"

# ---------------------------------------------------------------------------
section "Fault injection: alerts.jsonl partial-tail cleanup preserves complete lines"
# Simulate a crash between alert writes: two complete JSON lines followed by a
# line without '\n'.  The plugin startup path must remove only the partial tail.
# The pcap is the zero-alert negative case, so no new lines are appended and the
# file must remain byte-for-byte equal to the two seeded complete lines.
tail_dir="$OUT/tail-cleanup"
rm -rf "$tail_dir"
mkdir -p "$tail_dir/spool/payloads" "$tail_dir/logs" "$tail_dir/seed"
chmod -R 0777 "$tail_dir"
printf '%s\n' '{"event_type":"alert","event_id":"seed-complete-1","payload_size":8,"upload_status":"pending"}' \
    > "$tail_dir/seed/expected.jsonl"
printf '%s\n' '{"event_type":"alert","event_id":"seed-complete-2","payload_size":0,"upload_status":"no_payload"}' \
    >> "$tail_dir/seed/expected.jsonl"
cp "$tail_dir/seed/expected.jsonl" "$tail_dir/spool/alerts.jsonl"
printf '%s' '{"event_type":"alert","event_id":"partial-tail-no-newline","paylo' \
    >> "$tail_dir/spool/alerts.jsonl"
# The engine runs as UID 10001; the seeded file must be truncatable by it.
chmod 0666 "$tail_dir/spool/alerts.jsonl"
tail_expected_sha="$(sha256sum "$tail_dir/seed/expected.jsonl" | awk '{print $1}')"
printf 'tail cleanup expected complete-line sha256: %s\n' "$tail_expected_sha"

tail_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$tail_dir/spool:/spool" \
    -v "$tail_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$tail_dir/stdout.log" 2>"$tail_dir/stderr.log"; then
    tail_rc=0
else
    tail_rc=$?
fi
cat "$tail_dir/stdout.log" "$tail_dir/stderr.log"
[ "$tail_rc" -eq 0 ] || fail "engine failed while cleaning a partial alerts.jsonl tail (exit $tail_rc)"
sudo chmod -R a+rX "$tail_dir/spool" "$tail_dir/logs"
python3 tests/verify_tail_cleanup.py \
    --spool "$tail_dir/spool" \
    --expected-complete "$tail_dir/seed/expected.jsonl"
tail_after_sha="$(sha256sum "$tail_dir/spool/alerts.jsonl" | awk '{print $1}')"
[ "$tail_expected_sha" = "$tail_after_sha" ] || fail \
    "alerts.jsonl changed beyond tail cleanup; expected $tail_expected_sha, got $tail_after_sha"

# Restart idempotency: a second startup must not touch the now-clean file.
tail_restart_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$tail_dir/spool:/spool" \
    -v "$tail_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$tail_dir/restart.stdout.log" 2>"$tail_dir/restart.stderr.log"; then
    tail_restart_rc=0
else
    tail_restart_rc=$?
fi
cat "$tail_dir/restart.stdout.log" "$tail_dir/restart.stderr.log"
[ "$tail_restart_rc" -eq 0 ] || fail "engine restart on a clean alerts.jsonl failed (exit $tail_restart_rc)"
sudo chmod -R a+rX "$tail_dir/spool"
python3 tests/verify_tail_cleanup.py \
    --spool "$tail_dir/spool" \
    --expected-complete "$tail_dir/seed/expected.jsonl"
tail_restart_sha="$(sha256sum "$tail_dir/spool/alerts.jsonl" | awk '{print $1}')"
[ "$tail_expected_sha" = "$tail_restart_sha" ] || fail \
    "restart changed an already-clean alerts.jsonl; expected $tail_expected_sha, got $tail_restart_sha"
printf 'tail cleanup: complete lines preserved across restart, partial tail removed\n'

section "Fault injection: a file containing only a partial alert line is truncated to empty"
tail_empty_dir="$OUT/tail-cleanup-empty"
rm -rf "$tail_empty_dir"
mkdir -p "$tail_empty_dir/spool/payloads" "$tail_empty_dir/logs" "$tail_empty_dir/seed"
chmod -R 0777 "$tail_empty_dir"
: > "$tail_empty_dir/seed/expected.jsonl"
printf '%s' '{"event_type":"alert","event_id":"only-partial' \
    > "$tail_empty_dir/spool/alerts.jsonl"
chmod 0666 "$tail_empty_dir/spool/alerts.jsonl"
tail_empty_rc=0
if timeout 300 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$tail_empty_dir/spool:/spool" \
    -v "$tail_empty_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$tail_empty_dir/stdout.log" 2>"$tail_empty_dir/stderr.log"; then
    tail_empty_rc=0
else
    tail_empty_rc=$?
fi
cat "$tail_empty_dir/stdout.log" "$tail_empty_dir/stderr.log"
[ "$tail_empty_rc" -eq 0 ] || fail "engine failed while cleaning a partial-only alerts.jsonl (exit $tail_empty_rc)"
sudo chmod -R a+rX "$tail_empty_dir/spool" "$tail_empty_dir/logs"
python3 tests/verify_tail_cleanup.py \
    --spool "$tail_empty_dir/spool" \
    --expected-complete "$tail_empty_dir/seed/expected.jsonl" \
    --allow-empty
[ ! -e "$tail_empty_dir/spool/alerts.jsonl" ] || [ ! -s "$tail_empty_dir/spool/alerts.jsonl" ] || fail \
    "a file holding only a partial alert line was not truncated to empty"
printf 'tail cleanup: partial-only file truncated to empty\n'

# ---------------------------------------------------------------------------
section "Start MinIO (HTTP readiness with a bounded wait)"
mkdir -p "$OUT/minio-data"
chmod 777 "$OUT/minio-data"
MINIO_NAME="${CONTAINER_PREFIX}-minio"
add_container "$MINIO_NAME"
if ! docker run -d --name "$MINIO_NAME" --network host \
    -e MINIO_ROOT_USER="$ACCESS_KEY" -e MINIO_ROOT_PASSWORD="$SECRET_KEY" \
    -e MINIO_ACCESS_KEY="$ACCESS_KEY" -e MINIO_SECRET_KEY="$SECRET_KEY" \
    -v "$OUT/minio-data:/bitnami/minio/data" \
    "$MINIO_IMAGE" >/dev/null; then
    fail "failed to start MinIO container"
fi
minio_ready=0
for _ in $(seq 1 90); do
    if curl -fsS http://127.0.0.1:9000/minio/health/live >/dev/null 2>&1; then
        minio_ready=1
        break
    fi
    sleep 1
done
if [ "$minio_ready" -ne 1 ]; then
    dump_docker_logs "$MINIO_NAME"
    fail "MinIO did not become ready at http://127.0.0.1:9000/minio/health/live within 90s"
fi
curl -fsS http://127.0.0.1:9000/minio/health/live
printf 'MinIO readiness confirmed\n'

minio_admin() {
    docker run --rm --network host \
        -v "$REPO_ROOT/tests:/tests:ro" \
        -v "$OUT:/out" \
        -e S3_ENDPOINT="$S3_ENDPOINT" \
        -e S3_ACCESS_KEY="$ACCESS_KEY" \
        -e S3_SECRET_KEY="$SECRET_KEY" \
        -e S3_REGION=us-east-1 \
        --entrypoint python3 "$UPLOADER_IMAGE" \
        /tests/minio_admin.py "$@"
}

section "Create bucket with versioning (overwrite detection)"
minio_admin ensure-bucket --bucket "$BUCKET"

verify_upload_phase() {
    local phase="$1"
    local spool="$2"
    local state="$3"
    local bucket="$4"
    local prefix="$5"
    shift 5
    docker run --rm --network host \
        -v "$REPO_ROOT/tests:/tests:ro" \
        -v "$spool:/spool:ro" \
        -v "$state:/state:ro" \
        -v "$FIXTURES:/fixture:ro" \
        -v "$OUT:/out" \
        -e S3_ENDPOINT="$S3_ENDPOINT" \
        -e S3_ACCESS_KEY="$ACCESS_KEY" \
        -e S3_SECRET_KEY="$SECRET_KEY" \
        -e S3_REGION=us-east-1 \
        --entrypoint python3 "$UPLOADER_IMAGE" \
        /tests/verify_upload.py \
        --spool /spool --state /state \
        --manifest /fixture/manifest.json \
        --bucket "$bucket" --prefix "$prefix" --phase "$phase" "$@"
}

wait_state_condition() {
    local state="$1"
    local condition="$2"
    local timeout_s="$3"
    local spool="${4:-$BASIC_SPOOL}"
    if [ "$#" -ge 4 ]; then
        shift 4
    else
        shift "$#"
    fi
    docker run --rm --network none \
        -v "$REPO_ROOT/tests:/tests:ro" \
        -v "$spool:/spool:ro" \
        -v "$state:/state:ro" \
        --entrypoint python3 "$UPLOADER_IMAGE" \
        /tests/wait_state.py \
        --state /state/upload_state.jsonl \
        --alerts /spool/alerts.jsonl \
        --failures /state/failures.log \
        --condition "$condition" --timeout "$timeout_s" "$@"
}

wait_state_settled() {
    local state="$1"
    local quiet="$2"
    local timeout_s="$3"
    docker run --rm --network none \
        -v "$REPO_ROOT/tests:/tests:ro" \
        -v "$state:/state:ro" \
        --entrypoint python3 "$UPLOADER_IMAGE" \
        /tests/wait_state_settled.py \
        --state /state/upload_state.jsonl \
        --quiet-seconds "$quiet" --timeout "$timeout_s"
}

verify_scanner_offset_file() {
    local state="$1"
    local spool="$2"
    docker run --rm --network none \
        -v "$REPO_ROOT/tests:/tests:ro" \
        -v "$state:/state:ro" \
        -v "$spool:/spool:ro" \
        --entrypoint python3 "$UPLOADER_IMAGE" \
        /tests/verify_scanner_offset.py \
        --state-dir /state \
        --alerts /spool/alerts.jsonl \
        --container-alerts /spool/alerts.jsonl --expect eof
}

run_uploader() {
    local name="$1"
    local spool="$2"
    local state="$3"
    local secret="$4"
    local max_attempts="$5"
    local reset_state="${6:-1}"
    local bucket="${7:-$BUCKET}"
    local prefix="${8:-$PREFIX}"
    local endpoint="${9:-$S3_ENDPOINT}"
    local check_remote="${10:-true}"
    local delete_after="${11:-false}"
    if [ "$reset_state" = "1" ]; then
        rm -rf "$state"
    fi
    mkdir -p "$state"
    chmod 0777 "$state"
    add_container "$name"
    if ! docker run -d --name "$name" --network host \
        -v "$spool:/spool:ro" \
        -v "$state:/state" \
        -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool -e STATE_DIR=/state \
        -e S3_ENDPOINT="$endpoint" \
        -e S3_BUCKET="$bucket" -e S3_PREFIX="$prefix" \
        -e S3_ACCESS_KEY="$ACCESS_KEY" -e S3_SECRET_KEY="$secret" \
        -e S3_REGION=us-east-1 -e S3_SECURE=false -e S3_VERIFY=false \
        -e CHECK_REMOTE="$check_remote" -e DELETE_AFTER_UPLOAD="$delete_after" \
        -e POLL_INTERVAL=1 -e UPLOAD_BASE_BACKOFF=1 -e UPLOAD_MAX_BACKOFF=2 \
        -e UPLOAD_MAX_ATTEMPTS="$max_attempts" -e LOG_LEVEL=INFO \
        "${RUN_UPLOADER_EXTRA_ENV[@]}" \
        "$UPLOADER_IMAGE" >/dev/null; then
        fail "failed to start uploader container $name"
    fi
}

section "Fault injection: uploader runs while MinIO is down; alerts stay pending"
stop_container "$MINIO_NAME"
STATE_DOWN="$OUT/uploader-state-down"
UP_DOWN="${CONTAINER_PREFIX}-uploader-down"
run_uploader "$UP_DOWN" "$BASIC_SPOOL" "$STATE_DOWN" "$SECRET_KEY" 0
wait_state_condition "$STATE_DOWN" pending-retry 120
assert_container_running "$UP_DOWN"
verify_upload_phase pending "$BASIC_SPOOL" "$STATE_DOWN" "$BUCKET" "$PREFIX"
printf 'uploader-down log (tail):\n'
dump_docker_logs_tail "$UP_DOWN" 20

section "Recovery: start MinIO and wait for automatic catch-up (no pause, no restart)"
# The same uploader process keeps retrying while MinIO starts.  A bucket that is
# still missing during startup is a transient NoSuchBucket, not a permanent
# failure, so no docker pause/unpause workaround is used here.  The container's
# StartedAt is captured to prove it was not restarted.
up_down_started_before="$(docker inspect --format '{{.State.StartedAt}}' "$UP_DOWN")"
[ -n "$up_down_started_before" ] || fail "could not read the uploader start time before recovery"
add_container "$MINIO_NAME"
if ! docker run -d --name "$MINIO_NAME" --network host \
    -e MINIO_ROOT_USER="$ACCESS_KEY" -e MINIO_ROOT_PASSWORD="$SECRET_KEY" \
    -e MINIO_ACCESS_KEY="$ACCESS_KEY" -e MINIO_SECRET_KEY="$SECRET_KEY" \
    -v "$OUT/minio-data:/bitnami/minio/data" \
    "$MINIO_IMAGE" >/dev/null; then
    fail "failed to restart MinIO container"
fi
minio_ready=0
for _ in $(seq 1 90); do
    if curl -fsS http://127.0.0.1:9000/minio/health/live >/dev/null 2>&1; then
        minio_ready=1
        break
    fi
    sleep 1
done
if [ "$minio_ready" -ne 1 ]; then
    dump_docker_logs "$MINIO_NAME"
    fail "MinIO did not become ready after restart within 90s"
fi
minio_admin ensure-bucket --bucket "$BUCKET"
wait_state_condition "$STATE_DOWN" uploaded-all 240
verify_upload_phase uploaded "$BASIC_SPOOL" "$STATE_DOWN" "$BUCKET" "$PREFIX" \
    --snapshot-out "/out/objects-after-recovery.json"
assert_container_running "$UP_DOWN"
up_down_started_after="$(docker inspect --format '{{.State.StartedAt}}' "$UP_DOWN")"
[ "$up_down_started_before" = "$up_down_started_after" ] || fail \
    "recovery restarted the uploader container; the same process must retry and catch up"
if ! docker logs "$UP_DOWN" >"$OUT/uploader-recovery.log" 2>&1; then
    echo "warning: could not read recovery uploader logs" >&2
fi
if grep -Fq "$SECRET_KEY" "$OUT/uploader-recovery.log"; then
    fail "uploader recovery log leaked the secret value"
fi
printf 'uploader-recovery log (tail):\n'
dump_docker_logs_tail "$UP_DOWN" 30

section "Fault injection: invalid credentials produce an explicit failed state"
STATE_WRONG="$OUT/uploader-state-wrong"
UP_WRONG="${CONTAINER_PREFIX}-uploader-wrong"
run_uploader "$UP_WRONG" "$BASIC_SPOOL" "$STATE_WRONG" "$WRONG_SECRET" 3
wait_state_condition "$STATE_WRONG" any-failed 120
verify_upload_phase failed "$BASIC_SPOOL" "$STATE_WRONG" "$BUCKET" "$PREFIX" \
    --snapshot-compare "/out/objects-after-recovery.json"
if ! docker logs "$UP_WRONG" >"$OUT/uploader-wrong.log" 2>&1; then
    echo "warning: could not read wrong-credential uploader logs" >&2
fi
cat "$OUT/uploader-wrong.log"
if grep -Fq "$WRONG_SECRET" "$OUT/uploader-wrong.log"; then
    fail "uploader log leaked the secret value"
fi
stop_container "$UP_WRONG"

section "Fault injection: uploader restart with existing state is idempotent"
stop_container "$UP_DOWN"
UP_RESTART="${CONTAINER_PREFIX}-uploader-restart"
run_uploader "$UP_RESTART" "$BASIC_SPOOL" "$STATE_DOWN" "$SECRET_KEY" 0 0
# Watch object versions for a bounded window: a re-upload would create a new
# S3 version even when the bytes are identical.
minio_admin watch-snapshot --bucket "$BUCKET" --prefix "$PREFIX" \
    --snapshot /out/objects-after-recovery.json --duration 15 --interval 1
verify_upload_phase uploaded "$BASIC_SPOOL" "$STATE_DOWN" "$BUCKET" "$PREFIX" \
    --snapshot-compare "/out/objects-after-recovery.json"
assert_container_running "$UP_RESTART"
stop_container "$UP_RESTART"

section "Fault injection: lost local state is rebuilt via remote HEAD without overwrite"
STATE_LOST="$OUT/uploader-state-lost"
UP_LOST="${CONTAINER_PREFIX}-uploader-lost"
run_uploader "$UP_LOST" "$BASIC_SPOOL" "$STATE_LOST" "$SECRET_KEY" 0
wait_state_condition "$STATE_LOST" uploaded-all 180
verify_upload_phase uploaded "$BASIC_SPOOL" "$STATE_LOST" "$BUCKET" "$PREFIX" \
    --snapshot-compare "/out/objects-after-recovery.json"
assert_container_running "$UP_LOST"
stop_container "$UP_LOST"

# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
section "Bounded queues: MinIO down, tiny limits, more alerts than the bounds"
# The queue-bounds unit test proves the exact pending/queued rejection and
# scanner offset.  This integration case proves the same tiny limits still
# catch up without losing a line and without creating duplicate object
# versions after MinIO recovers.
QUEUE_BUCKET="${BUCKET}-queue"
QUEUE_PREFIX="queue/"
QUEUE_SPOOL="$OUT/spool-queue-bounded"
rm -rf "$QUEUE_SPOOL"
mkdir -p "$QUEUE_SPOOL"
chmod -R 0777 "$QUEUE_SPOOL"
python3 tests/make_uploader_spool.py \
    --out "$QUEUE_SPOOL" \
    --bucket "$QUEUE_BUCKET" --prefix "$QUEUE_PREFIX" \
    --count 8 --repeat-first 2
chmod -R a+rX "$QUEUE_SPOOL"
QUEUE_DISTINCT="$(find "$QUEUE_SPOOL/payloads" -maxdepth 1 -type f | wc -l | tr -d ' ')"
[ "$QUEUE_DISTINCT" -ge 2 ] || fail "bounded-queue spool has fewer than 2 distinct payloads"
minio_admin ensure-bucket --bucket "$QUEUE_BUCKET"

stop_container "$MINIO_NAME"
STATE_QUEUE="$OUT/uploader-state-queue-bounded"
UP_QUEUE="${CONTAINER_PREFIX}-uploader-queue"
RUN_UPLOADER_EXTRA_ENV=(
    -e UPLOAD_MAX_PENDING_JOBS=2
    -e UPLOAD_MAX_QUEUED_EVENTS=3
    -e UPLOAD_VERIFIED_BUFFER=2
    -e UPLOAD_STATE_BUFFER=2
    -e UPLOAD_STATE_SCAN_WINDOW=4096
)
run_uploader "$UP_QUEUE" "$QUEUE_SPOOL" "$STATE_QUEUE" "$SECRET_KEY" 0 1 \
    "$QUEUE_BUCKET" "$QUEUE_PREFIX"
RUN_UPLOADER_EXTRA_ENV=()
add_container "$UP_QUEUE"
queue_started_before="$(docker inspect --format '{{.State.StartedAt}}' "$UP_QUEUE")"
[ -n "$queue_started_before" ] || fail "could not read the bounded-queue uploader start time"
# Wait until the first two payload jobs are retrying and the retry set has been
# stable for 8s at exactly two distinct payloads.  An unbounded implementation
# would advance to the remaining payloads and never satisfy max=2.
wait_state_condition "$STATE_QUEUE" retry-bound 180 "$QUEUE_SPOOL" \
    --min-distinct-payloads 2 --max-distinct-payloads 2 --settle-seconds 8
assert_container_running "$UP_QUEUE"
if [ -f "$STATE_QUEUE/upload_state.jsonl" ] && \
    sudo grep -Eq '"state":"(uploaded|failed)"' "$STATE_QUEUE/upload_state.jsonl"; then
    sudo cat "$STATE_QUEUE/upload_state.jsonl" >&2
    fail "bounded-queue uploader claimed uploaded/failed while MinIO was down"
fi
printf 'bounded queue: scanner held at the accepted set; no offset loss reported yet\n'

section "Recovery: bounded queues drain and every remaining alert is uploaded"
add_container "$MINIO_NAME"
if ! docker run -d --name "$MINIO_NAME" --network host \
    -e MINIO_ROOT_USER="$ACCESS_KEY" -e MINIO_ROOT_PASSWORD="$SECRET_KEY" \
    -e MINIO_ACCESS_KEY="$ACCESS_KEY" -e MINIO_SECRET_KEY="$SECRET_KEY" \
    -v "$OUT/minio-data:/bitnami/minio/data" \
    "$MINIO_IMAGE" >/dev/null; then
    fail "failed to restart MinIO for the bounded-queue recovery"
fi
minio_ready=0
for _ in $(seq 1 90); do
    if curl -fsS http://127.0.0.1:9000/minio/health/live >/dev/null 2>&1; then
        minio_ready=1
        break
    fi
    sleep 1
done
if [ "$minio_ready" -ne 1 ]; then
    dump_docker_logs "$MINIO_NAME"
    fail "MinIO did not become ready for the bounded-queue recovery within 90s"
fi
minio_admin ensure-bucket --bucket "$QUEUE_BUCKET"
wait_state_condition "$STATE_QUEUE" uploaded-all 300 "$QUEUE_SPOOL"
verify_upload_phase uploaded "$QUEUE_SPOOL" "$STATE_QUEUE" "$QUEUE_BUCKET" "$QUEUE_PREFIX" \
    --require-single-uploaded-row \
    --snapshot-out "/out/objects-after-queue-recovery.json"
minio_admin watch-snapshot --bucket "$QUEUE_BUCKET" --prefix "$QUEUE_PREFIX" \
    --snapshot /out/objects-after-queue-recovery.json --duration 15 --interval 1
verify_upload_phase uploaded "$QUEUE_SPOOL" "$STATE_QUEUE" "$QUEUE_BUCKET" "$QUEUE_PREFIX" \
    --require-single-uploaded-row \
    --snapshot-compare "/out/objects-after-queue-recovery.json"
wait_state_settled "$STATE_QUEUE" 2 60
verify_scanner_offset_file "$STATE_QUEUE" "$QUEUE_SPOOL"
assert_container_running "$UP_QUEUE"
queue_started_after="$(docker inspect --format '{{.State.StartedAt}}' "$UP_QUEUE")"
[ "$queue_started_before" = "$queue_started_after" ] || fail \
    "bounded-queue recovery restarted the uploader; the same process must drain the backlog"
dump_docker_logs_tail "$UP_QUEUE" 30
stop_container "$UP_QUEUE"
printf 'bounded queue: all alerts uploaded, one state row each, object versions unchanged\n'

section "NoSuchBucket: uploader starts before the bucket exists and catches up without restart"
LATE_BUCKET="${BUCKET}-late"
LATE_PREFIX="late/"
LATE_SPOOL="$OUT/spool-late-bucket"
rm -rf "$LATE_SPOOL"
mkdir -p "$LATE_SPOOL"
chmod -R 0777 "$LATE_SPOOL"
python3 tests/make_uploader_spool.py \
    --out "$LATE_SPOOL" \
    --bucket "$LATE_BUCKET" --prefix "$LATE_PREFIX" \
    --count 4
chmod -R a+rX "$LATE_SPOOL"
[ "$(minio_admin bucket-exists --bucket "$LATE_BUCKET")" = "absent" ] || fail \
    "late-bucket probe requires the bucket to be absent before the uploader starts"
STATE_LATE="$OUT/uploader-state-late-bucket"
UP_LATE="${CONTAINER_PREFIX}-uploader-late-bucket"
run_uploader "$UP_LATE" "$LATE_SPOOL" "$STATE_LATE" "$SECRET_KEY" 0 1 \
    "$LATE_BUCKET" "$LATE_PREFIX"
add_container "$UP_LATE"
late_started_before="$(docker inspect --format '{{.State.StartedAt}}' "$UP_LATE")"
[ -n "$late_started_before" ] || fail "could not read the late-bucket uploader start time"
# NoSuchBucket must be visible as a retry, and no event may be permanently
# failed before the bucket is created.
wait_state_condition "$STATE_LATE" failure-pattern 180 "$LATE_SPOOL" \
    --failure-pattern NoSuchBucket
assert_container_running "$UP_LATE"
if [ -f "$STATE_LATE/upload_state.jsonl" ] && \
    sudo grep -Eq '"state":"failed"' "$STATE_LATE/upload_state.jsonl"; then
    sudo cat "$STATE_LATE/upload_state.jsonl" >&2
    fail "NoSuchBucket permanently failed an event instead of retrying"
fi
printf 'NoSuchBucket observed as a retry (not a permanent failure); creating the bucket now\n'
minio_admin ensure-bucket --bucket "$LATE_BUCKET"
wait_state_condition "$STATE_LATE" uploaded-all 240 "$LATE_SPOOL"
verify_upload_phase uploaded "$LATE_SPOOL" "$STATE_LATE" "$LATE_BUCKET" "$LATE_PREFIX" \
    --require-single-uploaded-row
wait_state_settled "$STATE_LATE" 2 60
verify_scanner_offset_file "$STATE_LATE" "$LATE_SPOOL"
assert_container_running "$UP_LATE"
late_started_after="$(docker inspect --format '{{.State.StartedAt}}' "$UP_LATE")"
[ "$late_started_before" = "$late_started_after" ] || fail \
    "late-bucket recovery restarted the uploader; bucket creation must recover the same process"
dump_docker_logs_tail "$UP_LATE" 30
stop_container "$UP_LATE"
printf 'NoSuchBucket: bucket created after startup, same uploader caught up automatically\n'

section "Restart idempotency: small state window must not duplicate state rows or objects"
RESTART_BUCKET="${BUCKET}-state-restart"
RESTART_PREFIX="restart/"
RESTART_SPOOL="$OUT/spool-state-restart"
rm -rf "$RESTART_SPOOL"
mkdir -p "$RESTART_SPOOL"
chmod -R 0777 "$RESTART_SPOOL"
python3 tests/make_uploader_spool.py \
    --out "$RESTART_SPOOL" \
    --bucket "$RESTART_BUCKET" --prefix "$RESTART_PREFIX" \
    --count 60 --payload-size 64
chmod -R a+rX "$RESTART_SPOOL"
RESTART_EVENTS="$(grep -c . "$RESTART_SPOOL/alerts.jsonl")"
minio_admin ensure-bucket --bucket "$RESTART_BUCKET"
STATE_RESTART="$OUT/uploader-state-restart-window"
UP_RESTART_A="${CONTAINER_PREFIX}-uploader-restart-window-a"
RUN_UPLOADER_EXTRA_ENV=(
    -e UPLOAD_STATE_BUFFER=2
    -e UPLOAD_STATE_SCAN_WINDOW=4096
)
run_uploader "$UP_RESTART_A" "$RESTART_SPOOL" "$STATE_RESTART" "$SECRET_KEY" 0 1 \
    "$RESTART_BUCKET" "$RESTART_PREFIX"
RUN_UPLOADER_EXTRA_ENV=()
add_container "$UP_RESTART_A"
wait_state_condition "$STATE_RESTART" uploaded-all 300 "$RESTART_SPOOL"
verify_upload_phase uploaded "$RESTART_SPOOL" "$STATE_RESTART" "$RESTART_BUCKET" "$RESTART_PREFIX" \
    --require-single-uploaded-row \
    --snapshot-out "/out/objects-after-state-restart.json"
wait_state_settled "$STATE_RESTART" 2 60
verify_scanner_offset_file "$STATE_RESTART" "$RESTART_SPOOL"
state_rows_before="$(sudo awk 'NF { n++ } END { print n + 0 }' "$STATE_RESTART/upload_state.jsonl")"
state_bytes_before="$(sudo stat -c %s "$STATE_RESTART/upload_state.jsonl")"
[ "$state_rows_before" -eq "$RESTART_EVENTS" ] || fail \
    "first uploader run wrote $state_rows_before state rows for $RESTART_EVENTS events"
[ "$state_bytes_before" -gt 4096 ] || fail \
    "state file is only $state_bytes_before bytes; it must exceed the 4096-byte replay window"
printf 'restart baseline: %s events, %s state rows, %s state bytes\n' \
    "$RESTART_EVENTS" "$state_rows_before" "$state_bytes_before"
stop_container "$UP_RESTART_A"

UP_RESTART_B="${CONTAINER_PREFIX}-uploader-restart-window-b"
RUN_UPLOADER_EXTRA_ENV=(
    -e UPLOAD_STATE_BUFFER=2
    -e UPLOAD_STATE_SCAN_WINDOW=4096
)
run_uploader "$UP_RESTART_B" "$RESTART_SPOOL" "$STATE_RESTART" "$SECRET_KEY" 0 0 \
    "$RESTART_BUCKET" "$RESTART_PREFIX"
RUN_UPLOADER_EXTRA_ENV=()
add_container "$UP_RESTART_B"
restart_started_before="$(docker inspect --format '{{.State.StartedAt}}' "$UP_RESTART_B")"
[ -n "$restart_started_before" ] || fail "could not read the restart uploader start time"
wait_state_settled "$STATE_RESTART" 5 90
if ! docker logs "$UP_RESTART_B" >"$OUT/uploader-restart.log" 2>&1; then
    echo "warning: could not read restart uploader logs" >&2
fi
grep -Fq "started endpoint=" "$OUT/uploader-restart.log" || fail \
    "restart uploader never logged startup; state settle cannot be trusted"
state_rows_after="$(sudo awk 'NF { n++ } END { print n + 0 }' "$STATE_RESTART/upload_state.jsonl")"
[ "$state_rows_after" -eq "$state_rows_before" ] || fail \
    "restart appended duplicate state rows: before=$state_rows_before after=$state_rows_after"
verify_scanner_offset_file "$STATE_RESTART" "$RESTART_SPOOL"
verify_upload_phase uploaded "$RESTART_SPOOL" "$STATE_RESTART" "$RESTART_BUCKET" "$RESTART_PREFIX" \
    --require-single-uploaded-row \
    --snapshot-compare "/out/objects-after-state-restart.json"
minio_admin watch-snapshot --bucket "$RESTART_BUCKET" --prefix "$RESTART_PREFIX" \
    --snapshot /out/objects-after-state-restart.json --duration 15 --interval 1
assert_container_running "$UP_RESTART_B"
restart_started_after="$(docker inspect --format '{{.State.StartedAt}}' "$UP_RESTART_B")"
[ "$restart_started_before" = "$restart_started_after" ] || fail \
    "restart-idempotency uploader container restarted unexpectedly"
dump_docker_logs_tail "$UP_RESTART_B" 30
stop_container "$UP_RESTART_B"
printf 'restart idempotency: %s rows before/after, object versions unchanged\n' \
    "$state_rows_before"

section "Remote content verification: missing/mismatched HEAD sha256 is not trusted"
# Build a second engine spool against its own bucket/prefix so tampering cannot
# disturb the recovery/idempotency snapshots above.  Four payloads are
# pre-seeded: wrong bytes with a bogus metadata sha256, wrong bytes with no
# metadata, correct bytes with no metadata, and correct bytes with a bogus
# metadata sha256.  A size-only uploader would mark the wrong-byte objects
# uploaded; verify_upload.py GET-recomputes SHA-256 and fails it.  An uploader
# that refuses metadata-less/mismatched objects instead of GET-recomputing or
# re-uploading leaves the state pending and times out.
META_BUCKET="${BUCKET}-meta"
META_PREFIX="suricata-meta/"
meta_dir="$OUT/engine-meta"
rm -rf "$meta_dir"
mkdir -p "$meta_dir/spool" "$meta_dir/logs"
chmod -R 0777 "$meta_dir"
meta_rc=0
if timeout 600 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$meta_dir/spool:/spool" \
    -v "$meta_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/spool -e NSMBIT_SPOOL_DIR=/spool \
    -e S3_BUCKET="$META_BUCKET" -e NSMBIT_MINIO_BUCKET="$META_BUCKET" \
    -e S3_PREFIX="$META_PREFIX" -e NSMBIT_MINIO_PREFIX="$META_PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/basic.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$meta_dir/stdout.log" 2>"$meta_dir/stderr.log"; then
    meta_rc=0
else
    meta_rc=$?
fi
cat "$meta_dir/stdout.log" "$meta_dir/stderr.log"
[ "$meta_rc" -eq 0 ] || fail "engine meta-bucket run exited with code $meta_rc"
sudo chmod -R a+rX "$meta_dir/spool" "$meta_dir/logs"
python3 tests/verify_alerts.py \
    --case basic \
    --spool "$meta_dir/spool" \
    --logdir "$meta_dir/logs" \
    --manifest "$MANIFEST" \
    --bucket "$META_BUCKET" \
    --prefix "$META_PREFIX"

minio_admin ensure-bucket --bucket "$META_BUCKET"
rm -rf "$OUT/remote-faults" "$OUT/remote-faults.tsv" "$OUT/remote-faults.json"
mkdir -p "$OUT/remote-faults"
chmod -R 0777 "$OUT/remote-faults"
python3 tests/prepare_remote_faults.py \
    --spool "$meta_dir/spool" \
    --host-out "$OUT/remote-faults" \
    --container-out /out/remote-faults \
    --plan "$OUT/remote-faults.tsv" \
    --json-out "$OUT/remote-faults.json"
chmod -R a+rX "$OUT/remote-faults" "$OUT/remote-faults.tsv" "$OUT/remote-faults.json"
while IFS=$'\t' read -r role payload_id key body metadata_sha; do
    [ -n "$role" ] || continue
    printf 'seeding probe %s: key=%s metadata_sha256=%s\n' "$role" "$key" "$metadata_sha"
    if [ "$metadata_sha" = "-" ]; then
        minio_admin put-object --bucket "$META_BUCKET" --key "$key" --body-file "$body"
    else
        minio_admin put-object --bucket "$META_BUCKET" --key "$key" --body-file "$body" \
            --metadata "sha256=$metadata_sha"
    fi
    minio_admin head-object --bucket "$META_BUCKET" --key "$key" \
        > "$OUT/remote-faults/$role.before.head.json"
    cat "$OUT/remote-faults/$role.before.head.json"
done < "$OUT/remote-faults.tsv"

STATE_META="$OUT/uploader-state-meta"
UP_META="${CONTAINER_PREFIX}-uploader-meta"
run_uploader "$UP_META" "$meta_dir/spool" "$STATE_META" "$SECRET_KEY" 0 1 "$META_BUCKET" "$META_PREFIX"
wait_state_condition "$STATE_META" uploaded-all 240 "$meta_dir/spool"
verify_upload_phase uploaded "$meta_dir/spool" "$STATE_META" "$META_BUCKET" "$META_PREFIX"
assert_container_running "$UP_META"
while IFS=$'\t' read -r role payload_id key body metadata_sha; do
    [ -n "$role" ] || continue
    minio_admin head-object --bucket "$META_BUCKET" --key "$key" \
        > "$OUT/remote-faults/$role.after.head.json"
    cat "$OUT/remote-faults/$role.after.head.json"
done < "$OUT/remote-faults.tsv"
dump_docker_logs_tail "$UP_META" 30
stop_container "$UP_META"
printf 'remote content verification: wrong-size/wrong-metadata probes content-verified after upload\n'

# ---------------------------------------------------------------------------
section "Fault injection: missing local payload is an explicit permanent failure"
MISSING_SHA="$(python3 tests/spool_query.py pick-unique-payload --alerts "$BASIC_ALERTS")"
MISSING_KEY="${PREFIX}${MISSING_SHA}"
printf 'permanent-failure payload sha256: %s\n' "$MISSING_SHA"
[ "$(minio_admin object-exists --bucket "$BUCKET" --key "$MISSING_KEY")" = "present" ] || fail \
    "expected $MISSING_KEY to exist before the permanent-failure probe"
minio_admin delete-object --bucket "$BUCKET" --key "$MISSING_KEY"
[ "$(minio_admin object-exists --bucket "$BUCKET" --key "$MISSING_KEY")" = "absent" ] || fail \
    "could not remove $MISSING_KEY before the permanent-failure probe"

PERM_SPOOL="$OUT/spool-missing-payload"
rm -rf "$PERM_SPOOL"
cp -r "$BASIC_SPOOL" "$PERM_SPOOL"
chmod -R u+rwX "$PERM_SPOOL"
rm -f "$PERM_SPOOL/payloads/$MISSING_SHA"
[ ! -e "$PERM_SPOOL/payloads/$MISSING_SHA" ] || fail \
    "could not remove the local payload for the permanent-failure probe"
STATE_PERM="$OUT/uploader-state-permanent"
UP_PERM="${CONTAINER_PREFIX}-uploader-permanent"
# CHECK_REMOTE=false skips the pre-upload remote check, so the missing local
# object cannot be masked by an object left over from the recovery tests.
run_uploader "$UP_PERM" "$PERM_SPOOL" "$STATE_PERM" "$SECRET_KEY" 3 1 \
    "$BUCKET" "$PREFIX" "$S3_ENDPOINT" false false
wait_state_condition "$STATE_PERM" all-final 240 "$PERM_SPOOL"
verify_upload_phase permanent-failed "$PERM_SPOOL" "$STATE_PERM" "$BUCKET" "$PREFIX" \
    --missing-payload "$MISSING_SHA" --max-attempts 3
assert_container_running "$UP_PERM"
[ "$(minio_admin object-exists --bucket "$BUCKET" --key "$MISSING_KEY")" = "absent" ] || fail \
    "a missing/corrupt local payload was uploaded as if valid"
dump_docker_logs_tail "$UP_PERM" 20
stop_container "$UP_PERM"
printf 'permanent failure: missing local payload failed explicitly without upload, within the attempt bound\n'

# ---------------------------------------------------------------------------
section "Fault injection: transient failures stop retrying at UPLOAD_MAX_ATTEMPTS"
STATE_BOUNDED="$OUT/uploader-state-bounded-attempts"
UP_BOUNDED="${CONTAINER_PREFIX}-uploader-bounded"
run_uploader "$UP_BOUNDED" "$BASIC_SPOOL" "$STATE_BOUNDED" "$SECRET_KEY" 3 1 \
    "$BUCKET" "$PREFIX" "http://127.0.0.1:1" true false
wait_state_condition "$STATE_BOUNDED" failed-all 180 "$BASIC_SPOOL"
verify_upload_phase failed-all "$BASIC_SPOOL" "$STATE_BOUNDED" "$BUCKET" "$PREFIX" \
    --max-attempts 3
assert_container_running "$UP_BOUNDED"
[ -s "$STATE_BOUNDED/failures.log" ] || fail "bounded retry produced no failures.log evidence"
dump_docker_logs_tail "$UP_BOUNDED" 20
stop_container "$UP_BOUNDED"
printf 'bounded retry: every event reached an explicit failed state within 3 attempts\n'

section "Fault injection: missing spool directory is rejected at startup"
missing_dir="$OUT/failure-missing-spool"
rm -rf "$missing_dir"
mkdir -p "$missing_dir/logs" "$missing_dir/parent"
chmod -R 0777 "$missing_dir"
# The parent is writable, so an implementation that silently creates the spool
# would start successfully and fail this assertion.  The product contract says
# a missing spool must be rejected at startup, not created implicitly.
missing_rc=0
if timeout 120 docker run --rm --network none \
    -v "$FIXTURES:/fixtures:ro" \
    -v "$missing_dir/parent:/missing-parent" \
    -v "$missing_dir/logs:/var/log/suricata" \
    -e SPOOL_DIR=/missing-parent/spool \
    -e NSMBIT_SPOOL_DIR=/missing-parent/spool \
    -e S3_BUCKET="$BUCKET" -e S3_PREFIX="$PREFIX" \
    "$ENGINE_IMAGE" -r /fixtures/negative.pcap \
    -S /fixtures/rules.rules \
    -l /var/log/suricata \
    >"$missing_dir/stdout.log" 2>"$missing_dir/stderr.log"; then
    missing_rc=0
else
    missing_rc=$?
fi
cat "$missing_dir/stdout.log" "$missing_dir/stderr.log"
[ "$missing_rc" -ne 0 ] || fail "engine started despite a missing spool directory (expected non-zero exit)"
[ -s "$missing_dir/stderr.log" ] || fail "missing-spool failure produced no stderr diagnostic"
assert_file_contains "$missing_dir/stderr.log" "spool|writ|permission|no such|not exist|read-only|missing" \
    "missing-spool stderr does not identify the spool/writability problem"
printf 'missing-spool exit code: %s\n' "$missing_rc"

section "Assert alerts.jsonl was never modified by the uploader"
ALERTS_SHA_AFTER="$(sha256sum "$BASIC_ALERTS" | awk '{print $1}')"
printf 'alerts.jsonl sha256 after uploader: %s\n' "$ALERTS_SHA_AFTER"
[ "$ALERTS_SHA_BEFORE" = "$ALERTS_SHA_AFTER" ] || fail \
    "uploader modified alerts.jsonl; alert rows must be immutable"

# ---------------------------------------------------------------------------
# Client-ACK STATE_MATCH evidence (P1 #11).  Kept after the uploader fault
# injection so its evidence is produced even if this engine-placement case
# fails; it is still a required gate (non-zero exit stops the run).  The server
# ACK (to_client) reverse placement is NOT covered; see coverage-gaps.txt.
run_engine_case ack_state

# ---------------------------------------------------------------------------
section "Evidence summary"
printf 'engine image: %s (%s, %s)\n' "$ENGINE_IMAGE" "$engine_id" "$engine_arch"
printf 'uploader image: %s (%s)\n' "$UPLOADER_IMAGE" "$uploader_arch"
printf 'suricata -V: %s\n' "$version_output"
printf 'alerts.jsonl sha256: %s\n' "$ALERTS_SHA_AFTER"
printf 'basic spool listing:\n'
find "$BASIC_SPOOL" -maxdepth 2 -type f -printf '%P %s bytes\n' | sort
printf 'recovery upload_state.jsonl tail:\n'
sudo tail -n 10 "$STATE_DOWN/upload_state.jsonl"
printf 'object snapshot after recovery:\n'
cat "$OUT/objects-after-recovery.json"
printf 'note: the permanent-failure probe removed remote key %s after that snapshot\n' "$MISSING_KEY"

printf '\nengine-suricata CI passed.\n'
