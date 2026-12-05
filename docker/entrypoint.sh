#!/bin/sh
# nsmBit engine-suricata entrypoint.
#
# Startup is gated on the native alert plugin actually loading:
#   1. remove any stale readiness marker,
#   2. run `suricata -T`, which loads plugins, runs plugin Init (spool
#      self-check) and the logging-ready callback,
#   3. require the plugin-written marker, then exec the real process.
#
# Arguments after the entrypoint are passed to Suricata (for example
# `-r /pcaps/in.pcap` or `-i eth0`).  Without arguments, SURICATA_PCAP or
# SURICATA_INTERFACE selects the input; otherwise the entrypoint exits 2.

set -eu

CONF="${SURICATA_CONFIG:-/etc/suricata/suricata.yaml}"
SPOOL="${SPOOL_DIR:-/var/lib/suricata/spool}"
READY="${SPOOL}/.plugin-ready"

# Version/info queries do not need the alert plugin or a writable spool; do not
# gate them on startup self-checks.
case " $* " in
    *" -V "*|*" --build-info "*)
        exec suricata "$@"
        ;;
esac

# Respect an explicit -c/--config from the caller (the CI harness passes one),
# otherwise use SURICATA_CONFIG.
CALLER_CONF=""
prev=""
for arg in "$@"; do
    if [ "$prev" = "-c" ] || [ "$prev" = "--config" ]; then
        CALLER_CONF="$arg"
    fi
    prev="$arg"
done
if [ -n "$CALLER_CONF" ]; then
    CONF="$CALLER_CONF"
fi

if [ ! -r "$CONF" ]; then
    echo "nsmbit-entrypoint: configuration not readable: $CONF" >&2
    exit 2
fi

if ! rm -f "$READY"; then
    echo "nsmbit-entrypoint: cannot remove stale readiness marker: $READY" >&2
    exit 1
fi

if ! suricata -T -c "$CONF"; then
    echo "nsmbit-entrypoint: Suricata configuration test failed" >&2
    exit 1
fi

if [ ! -s "$READY" ]; then
    echo "nsmbit-entrypoint: nsmbit alert plugin did not initialize; refusing to start without an alert output" >&2
    exit 1
fi

rm -f "$READY"

if [ "$#" -gt 0 ]; then
    if [ -n "$CALLER_CONF" ]; then
        exec suricata "$@"
    fi
    exec suricata -c "$CONF" "$@"
fi

if [ -n "${SURICATA_PCAP:-}" ]; then
    exec suricata -c "$CONF" -r "$SURICATA_PCAP"
fi

if [ -n "${SURICATA_INTERFACE:-}" ]; then
    exec suricata -c "$CONF" -i "$SURICATA_INTERFACE"
fi

echo "nsmbit-entrypoint: no input selected; pass Suricata args, or set SURICATA_PCAP or SURICATA_INTERFACE" >&2
exit 2
