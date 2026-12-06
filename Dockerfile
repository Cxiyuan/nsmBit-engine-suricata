# Stage 1: build the native Suricata output plugin against the exact
# Suricata 8.0.8 source release.  The runtime image (jasonish/suricata) does
# not ship development headers or libsuricata, so the plugin is compiled in a
# builder that has the matching source tree and Rust generated headers.
FROM almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047 AS plugin-builder

ARG TARGETARCH
ARG SURICATA_VERSION=8.0.8
# Official OISF release tarball (same download the upstream image build uses).
ARG SURICATA_SRC_SHA256=bb56bbaeb4da81b4c90e61148f93b789ea924412207388bc9cba0a7ac6a24a8f
ARG SURICATA_SRC_URL=https://www.openinfosecfoundation.org/download/suricata-8.0.8.tar.gz
# jasonish/docker-suricata builds Vectorscan (a portable Hyperscan fork) on
# aarch64 because EPEL has no hyperscan-devel there.  The source is pinned by
# digest so the builder cannot silently drift to a different fork build.
ARG VECTORSCAN_VERSION=5.4.12
ARG VECTORSCAN_SRC_SHA256=1ac4f3c038ac163973f107ac4423a6b246b181ffd97fdd371696b2517ec9b3ed
ARG CORES=2

# Deterministic builder: base image is digest-pinned, and specific packages
# are installed (no `dnf -y update`), so package resolution is bounded to the
# pinned base image and does not drift with network/EPEL updates.
RUN dnf -y install epel-release dnf-plugins-core \
    && dnf config-manager --set-enabled crb \
    && dnf -y install \
        autoconf \
        automake \
        cbindgen \
        clang \
        diffutils \
        dpdk-devel \
        elfutils-libelf-devel \
        file \
        file-devel \
        gcc \
        gcc-c++ \
        git \
        hiredis-devel \
        jansson-devel \
        jq \
        libbpf-devel \
        libcap-ng-devel \
        libevent-devel \
        libmaxminddb-devel \
        libnet-devel \
        libnetfilter_queue-devel \
        libnfnetlink-devel \
        libpcap-devel \
        libprelude-devel \
        libtool \
        libyaml-devel \
        lz4-devel \
        make \
        numactl-devel \
        patch \
        pcre2-devel \
        pkgconfig \
        python3-devel \
        python3-yaml \
        rust \
        cargo \
        which \
        zlib-devel \
    && if [ "${TARGETARCH}" = "amd64" ] || [ "$(uname -m)" = "x86_64" ]; then \
        dnf -y install hyperscan-devel; \
    fi \
    && dnf clean all

# jasonish/docker-suricata builds Vectorscan (a portable Hyperscan fork) on
# aarch64 because EPEL has no hyperscan-devel there.  The runtime image is
# built with Hyperscan enabled on both architectures, so the plugin must be
# compiled with the same HAVE_HYPERSCAN/struct layout.
RUN if [ "${TARGETARCH}" = "arm64" ] || [ "$(uname -m)" = "aarch64" ]; then \
        dnf -y install cmake boost-devel ragel sqlite-devel && \
        mkdir -p /src/vectorscan && cd /src/vectorscan && \
        curl -fsSL "https://github.com/VectorCamp/vectorscan/archive/refs/tags/vectorscan/${VECTORSCAN_VERSION}.tar.gz" \
            -o vectorscan.tar.gz \
            && echo "${VECTORSCAN_SRC_SHA256}  vectorscan.tar.gz" | sha256sum -c - \
            && tar -xzf vectorscan.tar.gz --strip-components=1 \
            && cmake -B build \
                -DCMAKE_INSTALL_PREFIX=/usr \
                -DCMAKE_INSTALL_LIBDIR=lib64 \
                -DCMAKE_BUILD_TYPE=Release \
                -DBUILD_SHARED_LIBS=ON \
                -DBUILD_EXAMPLES=OFF \
                -DBUILD_BENCHMARKS=OFF && \
        cmake --build build -j "${CORES}" && \
        cmake --install build && \
        ldconfig; \
    fi

WORKDIR /src

RUN curl -fsSLo suricata-${SURICATA_VERSION}.tar.gz "${SURICATA_SRC_URL}" \
    && echo "${SURICATA_SRC_SHA256}  suricata-${SURICATA_VERSION}.tar.gz" | sha256sum -c - \
    && tar -xzf suricata-${SURICATA_VERSION}.tar.gz

WORKDIR /src/suricata-${SURICATA_VERSION}

# The plugin includes the Suricata headers and directly reads Packet /
# PacketAlert fields (payload, payload_len, alerts, pcap_cnt, flow,
# flowflags), so the layout of those fields must match the runtime binary.
#
# Only features whose development packages are available in this builder are
# enabled: hiredis-devel, libmaxminddb-devel (geoip), libbpf-devel (ebpf) and
# hyperscan-devel.
#
# --enable-dpdk, --enable-nfqueue and --enable-profiling-rules are
# deliberately not passed:
#   * dpdk-devel on AlmaLinux 9 does not provide the DPDK headers Suricata
#     needs (rte_eal.h).  Enabling HAVE_DPDK therefore fails the plugin build
#     when it includes the capture/driver headers.
#   * DPDK and NFQUEUE are capture-driver features.  In Packet they only add
#     a variant to the capture-driver union, whose size is already fixed by
#     Packet.plugin_v[PLUGIN_VAR_SIZE] (64 bytes), so the union and the field
#     offsets the plugin reads are identical with or without them.
#   * profiling-rules only defines PROFILE_RULES for rule profiling and does
#     not change Packet or PacketAlert at all.
# None of the three alters the Packet/PacketAlert layout, so the runtime
# image (and its plugin ABI) can still load and run this plugin.
RUN ./configure \
        --prefix=/usr \
        --disable-shared \
        --disable-gccmarch-native \
        --enable-hiredis \
        --enable-geoip \
        --enable-ebpf \
    && make -j "${CORES}"

# Build the plugin using the configured source tree.
WORKDIR /build
COPY Makefile /build/Makefile
COPY src/plugin /build/src/plugin
RUN make OUT=/build/out SURICATA_SRC=/src/suricata-${SURICATA_VERSION} \
    && test -s /build/out/nsmbit-alert.so


# Stage 2: runtime image based on the pinned official 8.0.8 image.
FROM jasonish/suricata:8.0.8@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3

ARG SURICATA_VERSION=8.0.8

LABEL org.opencontainers.image.title="nsmBit engine-suricata" \
      org.opencontainers.image.description="Suricata 8.0.8 alert-only engine with content-addressed payload spool" \
      org.opencontainers.image.version="${SURICATA_VERSION}" \
      org.opencontainers.image.licenses="GPL-2.0-only"

# The official image creates a system 'suricata' account; use a deterministic
# non-root UID/GID shared with the uploader sidecar so spool files can be
# group-readable without making them world-readable.
RUN (getent group 10001 >/dev/null || groupadd --gid 10001 nsmbit) \
    && (getent passwd 10001 >/dev/null || useradd --uid 10001 --gid 10001 --system \
        --no-create-home --shell /usr/sbin/nologin nsmbit)

COPY --from=plugin-builder /build/out/nsmbit-alert.so /usr/lib/suricata/plugins/nsmbit-alert.so
COPY docker/suricata.yaml /etc/suricata/suricata.yaml
COPY docker/entrypoint.sh /usr/local/bin/nsmbit-entrypoint.sh
COPY docker/rules/local.rules /etc/suricata/rules/local.rules

RUN mkdir -p /var/lib/suricata/spool/payloads /var/lib/suricata/state \
    && chown -R 10001:10001 /var/lib/suricata /etc/suricata /var/log/suricata /var/run/suricata \
    && chmod 0750 /var/lib/suricata/spool /var/lib/suricata/spool/payloads /var/lib/suricata/state \
    && chmod 0755 /usr/local/bin/nsmbit-entrypoint.sh \
    && chmod 0644 /usr/lib/suricata/plugins/nsmbit-alert.so \
    && chmod 0640 /etc/suricata/suricata.yaml /etc/suricata/rules/local.rules

ENV SPOOL_DIR=/var/lib/suricata/spool \
    S3_BUCKET=nsmbit-alerts \
    S3_PREFIX=suricata \
    SURICATA_CONFIG=/etc/suricata/suricata.yaml

VOLUME ["/var/lib/suricata/spool"]

USER 10001:10001
STOPSIGNAL SIGTERM

# The entrypoint first runs `suricata -T`, which loads the plugin, runs its
# spool self-check and writes .plugin-ready.  A missing marker means the
# plugin did not load, so the container refuses to start instead of silently
# running without an alert output.
ENTRYPOINT ["/usr/local/bin/nsmbit-entrypoint.sh"]
