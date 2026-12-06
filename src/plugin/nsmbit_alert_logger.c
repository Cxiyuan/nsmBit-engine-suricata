/* SPDX-License-Identifier: GPL-2.0-only
 *
 * nsmBit Suricata alert output plugin.
 *
 * This plugin is the only data-plane alert producer in the image.  For every
 * packet that matched one or more rules it:
 *
 *   1. hashes and durably stores the *current packet's* application payload
 *      (`Packet.payload` / `payload_len`) in the spool directory,
 *   2. writes one EVE-compatible JSON line per alert with the content
 *      addressed MinIO index and an upload status of `pending` (or
 *      `no_payload`).
 *
 * The payload object is persisted with
 *   temp file -> write loop -> fsync(file) -> rename -> fsync(dir)
 * before the alert line is written.  The alert line is written and fsynced
 * under a process wide mutex.  Any write/fsync/rename failure is fatal:
 * Suricata exits non-zero instead of silently losing an alert.
 *
 * Standard EVE, fast, Lua and file-store outputs are disabled in
 * suricata.yaml; this plugin must remain the single alert path.
 */

#include "suricata-common.h"
#include "suricata-plugin.h"

#include "app-layer-protos.h"
#include "decode.h"
#include "flow.h"
#include "rust.h"
#include "output.h"
#include "output-packet.h"
#include "output-json.h"
#include "output-json-alert.h"
#include "util-debug.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "sha256.h"

#define NSMBIT_SCHEMA_VERSION "1"
#define NSMBIT_MAX_PATH 4096
#define NSMBIT_MAX_BUCKET 256
#define NSMBIT_MAX_PREFIX 512

typedef struct NsmbitPayloadRef_ {
    bool has_payload;
    uint16_t payload_len;
    char sha256[65];
    char key[NSMBIT_MAX_PREFIX + 80];
    char uri[NSMBIT_MAX_BUCKET + NSMBIT_MAX_PREFIX + 96];
} NsmbitPayloadRef;

static pthread_mutex_t g_alert_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_initialized = false;
static int g_alerts_fd = -1;
static uint64_t g_event_seq = 0;
static uint64_t g_tmp_seq = 0;

static char g_spool_dir[NSMBIT_MAX_PATH];
static char g_payload_dir[NSMBIT_MAX_PATH];
static char g_alerts_path[NSMBIT_MAX_PATH];
static char g_ready_path[NSMBIT_MAX_PATH];
static char g_bucket[NSMBIT_MAX_BUCKET];
static char g_prefix[NSMBIT_MAX_PREFIX];

static const char *EnvDefault(const char *name, const char *fallback)
{
    const char *value = getenv(name);
    if (value == NULL) {
        return fallback;
    }
    return value;
}

static void RequireAbsolutePath(const char *path, const char *what)
{
    if (path == NULL || path[0] != '/') {
        FatalError("nsmbit-alert: %s must be an absolute path, got \"%s\"", what,
                path == NULL ? "(null)" : path);
    }
}

static void NormalizePrefix(const char *raw, char *out, size_t out_len)
{
    const char *start = raw;
    size_t len;

    while (*start == '/') {
        start++;
    }
    len = strlen(start);
    while (len > 0 && start[len - 1] == '/') {
        len--;
    }
    if (len >= out_len) {
        FatalError("nsmbit-alert: S3_PREFIX is too long (max %zu)", out_len - 1);
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)start[i];
        if (c < 0x21 || c == 0x7f) {
            FatalError("nsmbit-alert: S3_PREFIX contains whitespace/control characters");
        }
    }
    memcpy(out, start, len);
    out[len] = '\0';
}

static void ValidateBucket(const char *bucket)
{
    size_t len;

    if (bucket == NULL || bucket[0] == '\0') {
        FatalError("nsmbit-alert: S3_BUCKET must not be empty");
    }
    len = strlen(bucket);
    if (len >= NSMBIT_MAX_BUCKET) {
        FatalError("nsmbit-alert: S3_BUCKET is too long (max %d)", NSMBIT_MAX_BUCKET - 1);
    }
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)bucket[i];
        if (c < 0x21 || c == 0x7f || c == '/') {
            FatalError("nsmbit-alert: S3_BUCKET contains whitespace/control characters or '/'");
        }
    }
}

static int MakePath(char *out, size_t out_len, const char *dir, const char *name)
{
    int written = snprintf(out, out_len, "%s/%s", dir, name);
    if (written < 0 || (size_t)written >= out_len) {
        return -1;
    }
    return 0;
}

static void EnsureDir(const char *path, const char *what)
{    char tmp[NSMBIT_MAX_PATH];
    size_t len = strlen(path);
    struct stat st;

    if (len == 0 || len >= sizeof(tmp)) {
        FatalError("nsmbit-alert: invalid %s path \"%s\"", what, path);
    }
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p != '/') {
            continue;
        }
        *p = '\0';
        if (mkdir(tmp, 0750) != 0 && errno != EEXIST) {
            FatalError("nsmbit-alert: cannot create %s directory \"%s\": %s", what, tmp,
                    strerror(errno));
        }
        *p = '/';
    }
    if (mkdir(tmp, 0750) != 0 && errno != EEXIST) {
        FatalError("nsmbit-alert: cannot create %s directory \"%s\": %s", what, tmp,
                strerror(errno));
    }
    if (stat(path, &st) != 0) {
        FatalError("nsmbit-alert: cannot stat %s directory \"%s\": %s", what, path,
                strerror(errno));
    }
    if (!S_ISDIR(st.st_mode)) {
        FatalError("nsmbit-alert: %s path \"%s\" is not a directory", what, path);
    }
}

static void RequireExistingDir(const char *path, const char *what)
{
    struct stat st;

    if (stat(path, &st) != 0) {
        if (errno == ENOENT) {
            FatalError("nsmbit-alert: %s directory \"%s\" does not exist (spool must be provisioned)",
                    what, path);
        }
        FatalError("nsmbit-alert: cannot stat %s directory \"%s\": %s", what, path,
                strerror(errno));
    }
    if (!S_ISDIR(st.st_mode)) {
        FatalError("nsmbit-alert: %s path \"%s\" is not a directory", what, path);
    }
}

static int WriteAll(int fd, const void *buf, size_t len)
{
    const uint8_t *p = buf;

    while (len > 0) {
        ssize_t written = write(fd, p, len);
        if (written < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (written == 0) {
            errno = EIO;
            return -1;
        }
        p += (size_t)written;
        len -= (size_t)written;
    }
    return 0;
}

static void FsyncDirOrDie(const char *path, const char *what)
{
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        FatalError("nsmbit-alert: cannot open %s directory \"%s\" for fsync: %s", what, path,
                strerror(errno));
    }
    if (fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        FatalError("nsmbit-alert: fsync of %s directory \"%s\" failed: %s", what, path,
                strerror(saved));
    }
    if (close(fd) != 0) {
        FatalError("nsmbit-alert: close of %s directory \"%s\" failed: %s", what, path,
                strerror(errno));
    }
}

static void CheckSameFilesystem(const char *spool, const char *payloads)
{
    struct stat spool_st;
    struct stat payload_st;

    if (stat(spool, &spool_st) != 0) {
        FatalError("nsmbit-alert: cannot stat spool \"%s\": %s", spool, strerror(errno));
    }
    if (stat(payloads, &payload_st) != 0) {
        FatalError("nsmbit-alert: cannot stat payload dir \"%s\": %s", payloads, strerror(errno));
    }
    if (spool_st.st_dev != payload_st.st_dev) {
        FatalError("nsmbit-alert: spool \"%s\" and payload dir \"%s\" are on different filesystems",
                spool, payloads);
    }
}

static void WriteFileDurable(const char *path, const char *dir, const char *content)
{
    char tmp[NSMBIT_MAX_PATH];
    uint64_t seq = __atomic_add_fetch(&g_tmp_seq, 1, __ATOMIC_RELAXED);
    int fd;

    if (snprintf(tmp, sizeof(tmp), "%s/.tmp-%ld-%" PRIu64, dir, (long)getpid(), seq) >=
            (int)sizeof(tmp)) {
        FatalError("nsmbit-alert: temporary path too long for \"%s\"", path);
    }
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
    if (fd < 0) {
        FatalError("nsmbit-alert: cannot create temporary file \"%s\": %s", tmp, strerror(errno));
    }
    if (WriteAll(fd, content, strlen(content)) != 0) {
        int saved = errno;
        close(fd);
        unlink(tmp);
        FatalError("nsmbit-alert: cannot write temporary file \"%s\": %s", tmp, strerror(saved));
    }
    if (fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        unlink(tmp);
        FatalError("nsmbit-alert: fsync of temporary file \"%s\" failed: %s", tmp, strerror(saved));
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(tmp);
        FatalError("nsmbit-alert: close of temporary file \"%s\" failed: %s", tmp, strerror(saved));
    }
    if (rename(tmp, path) != 0) {
        int saved = errno;
        unlink(tmp);
        FatalError("nsmbit-alert: rename \"%s\" -> \"%s\" failed: %s", tmp, path, strerror(saved));
    }
    FsyncDirOrDie(dir, "spool");
}

static void SpoolSelfCheck(void)
{
    char probe[NSMBIT_MAX_PATH];
    uint64_t seq = __atomic_add_fetch(&g_tmp_seq, 1, __ATOMIC_RELAXED);
    int fd;

    if (snprintf(probe, sizeof(probe), "%s/.write-probe-%ld-%" PRIu64, g_spool_dir,
                (long)getpid(), seq) >= (int)sizeof(probe)) {
        FatalError("nsmbit-alert: spool probe path too long");
    }
    fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
    if (fd < 0) {
        FatalError("nsmbit-alert: spool \"%s\" is not writable: %s", g_spool_dir, strerror(errno));
    }
    if (WriteAll(fd, "ok\n", 3) != 0) {
        int saved = errno;
        close(fd);
        unlink(probe);
        FatalError("nsmbit-alert: cannot write spool probe \"%s\": %s", probe, strerror(saved));
    }
    if (fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        unlink(probe);
        FatalError("nsmbit-alert: fsync of spool probe \"%s\" failed: %s", probe,
                strerror(saved));
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(probe);
        FatalError("nsmbit-alert: close of spool probe \"%s\" failed: %s", probe,
                strerror(saved));
    }
    if (unlink(probe) != 0) {
        FatalError("nsmbit-alert: cannot remove spool probe \"%s\": %s", probe, strerror(errno));
    }
    FsyncDirOrDie(g_spool_dir, "spool");
}

static void PersistPayload(const char *sha256_hex, const uint8_t *payload, uint16_t payload_len)
{
    char final_path[NSMBIT_MAX_PATH];
    char tmp_path[NSMBIT_MAX_PATH];
    int fd = -1;

    if (MakePath(final_path, sizeof(final_path), g_payload_dir, sha256_hex) != 0) {
        FatalError("nsmbit-alert: payload path too long");
    }

    for (int attempt = 0; attempt < 16; attempt++) {
        uint64_t seq = __atomic_add_fetch(&g_tmp_seq, 1, __ATOMIC_RELAXED);
        if (snprintf(tmp_path, sizeof(tmp_path), "%s/.tmp-%ld-%" PRIu64, g_payload_dir,
                    (long)getpid(), seq) >= (int)sizeof(tmp_path)) {
            FatalError("nsmbit-alert: temporary payload path too long");
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd >= 0) {
            break;
        }
        if (errno != EEXIST) {
            FatalError("nsmbit-alert: cannot create temporary payload \"%s\": %s", tmp_path,
                    strerror(errno));
        }
    }
    if (fd < 0) {
        FatalError("nsmbit-alert: cannot allocate temporary payload file in \"%s\"", g_payload_dir);
    }

    if (WriteAll(fd, payload, payload_len) != 0) {
        int saved = errno;
        close(fd);
        unlink(tmp_path);
        FatalError("nsmbit-alert: cannot write payload for %s: %s", sha256_hex,
                strerror(saved));
    }
    if (fsync(fd) != 0) {
        int saved = errno;
        close(fd);
        unlink(tmp_path);
        FatalError("nsmbit-alert: fsync of payload for %s failed: %s", sha256_hex,
                strerror(saved));
    }
    if (close(fd) != 0) {
        int saved = errno;
        unlink(tmp_path);
        FatalError("nsmbit-alert: close of payload for %s failed: %s", sha256_hex,
                strerror(saved));
    }
    if (rename(tmp_path, final_path) != 0) {
        int saved = errno;
        unlink(tmp_path);
        FatalError("nsmbit-alert: rename payload for %s failed: %s", sha256_hex,
                strerror(saved));
    }
    FsyncDirOrDie(g_payload_dir, "payload");
}

static void CheckShaSelfTest(void)
{
    static const char empty_digest[] =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    static const char abc_digest[] =
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    char hex[65];

    NsmbitSha256Hex("", 0, hex);
    if (strcmp(hex, empty_digest) != 0) {
        FatalError("nsmbit-alert: SHA-256 self-test failed for empty input");
    }
    NsmbitSha256Hex("abc", 3, hex);
    if (strcmp(hex, abc_digest) != 0) {
        FatalError("nsmbit-alert: SHA-256 self-test failed for \"abc\"");
    }
}

/**
 * Validate and truncate the tail of alerts.jsonl so only complete JSON lines
 * remain.  Only a partial trailing line (missing '\n') is removed; complete
 * lines are never deleted.  The truncation is fsynced to disk and to the
 * spool directory so a later restart sees the cleaned state.
 *
 * This runs on startup (PluginInit) and after any crash, not only in normal
 * operation, so a partially written alert line cannot leave a corrupt durable
 * log.
 */
static void CleanAlertLogTail(void)
{
    int fd = -1;
    int wfd = -1;
    size_t bytes = 0;
    size_t complete_len = 0;
    uint8_t *raw = NULL;
    struct stat st;

    fd = open(g_alerts_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            SCLogDebug("nsmbit-alert: alerts.jsonl does not exist yet; no tail cleanup needed");
            return;
        }
        FatalError("nsmbit-alert: cannot open alert log for tail cleanup: %s", strerror(errno));
    }

    if (fstat(fd, &st) != 0) {
        int saved = errno;
        close(fd);
        FatalError("nsmbit-alert: cannot fstat alert log: %s", strerror(saved));
    }
    if (st.st_size == 0) {
        close(fd);
        return;
    }
    if (st.st_size < 0) {
        close(fd);
        FatalError("nsmbit-alert: alert log reports a negative size");
    }
    bytes = (size_t)st.st_size;

    raw = malloc(bytes);
    if (raw == NULL) {
        close(fd);
        FatalError("nsmbit-alert: out of memory reading alert log (%zu bytes): %s", bytes,
                strerror(ENOMEM));
    }

    /* Read the whole file in a loop; a single read() may legitimately return
     * fewer bytes than requested.  A genuine short read (EOF before st_size)
     * means the file changed underneath us: abort instead of guessing which
     * bytes are complete and risk deleting complete lines. */
    {
        size_t got = 0;
        while (got < bytes) {
            ssize_t n = read(fd, raw + got, bytes - got);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                int saved = errno;
                free(raw);
                close(fd);
                FatalError("nsmbit-alert: cannot read alert log for tail cleanup: %s",
                        strerror(saved));
            }
            if (n == 0) {
                break;
            }
            got += (size_t)n;
        }
        if (close(fd) != 0) {
            free(raw);
            FatalError("nsmbit-alert: close of alert log after reading failed: %s",
                    strerror(errno));
        }
        if (got != bytes) {
            free(raw);
            FatalError("nsmbit-alert: short read of alert log (expected %zu bytes, got %zu); "
                    "refusing to truncate", bytes, got);
        }
    }

    /* Find the offset one past the last complete (newline-terminated) line.
     * complete_len == 0 means the file holds no complete line at all. */
    for (size_t i = bytes; i > 0; i--) {
        if (raw[i - 1] == '\n') {
            complete_len = i;
            break;
        }
    }
    free(raw);
    raw = NULL;

    if (complete_len == bytes) {
        SCLogDebug("nsmbit-alert: alerts.jsonl ends with a complete line; no tail cleanup needed");
        return;
    }

    /* Truncate in place to the end of the last complete line.  The file is
     * opened WITHOUT O_TRUNC: ftruncate preserves every byte before the new
     * offset, so complete lines are kept verbatim and only the partial
     * trailing bytes disappear.  Never zero the file first: that would turn
     * the preserved prefix into NUL padding. */
    wfd = open(g_alerts_path, O_WRONLY | O_CLOEXEC);
    if (wfd < 0) {
        FatalError("nsmbit-alert: cannot open alert log for truncation: %s", strerror(errno));
    }
    if (ftruncate(wfd, (off_t)complete_len) != 0) {
        int saved = errno;
        close(wfd);
        FatalError("nsmbit-alert: cannot truncate alert log \"%s\" to %zu bytes: %s",
                g_alerts_path, complete_len, strerror(saved));
    }
    if (fsync(wfd) != 0) {
        int saved = errno;
        close(wfd);
        FatalError("nsmbit-alert: fsync of truncated alert log failed: %s", strerror(saved));
    }
    if (close(wfd) != 0) {
        FatalError("nsmbit-alert: close of truncated alert log failed: %s", strerror(errno));
    }

    SCLogWarning("nsmbit-alert: truncated %zu trailing bytes from alerts.jsonl (last partial line removed)",
            bytes - complete_len);
    FsyncDirOrDie(g_spool_dir, "spool");
}

/**
 * Build the content-addressed payload reference for one packet.
 *
 * Contract: only the *current packet's* TCP/UDP application payload is
 * persisted.  A non-TCP/UDP match (ICMP, ARP, ...) is explicitly no_payload
 * even if the packet carries unrelated bytes, and a zero-length application
 * payload is no_payload as well.  The payload object is written (durably,
 * before any alert line) exactly once per packet, so several alerts from the
 * same packet share one content-addressed object.
 */
static void BuildPayloadRef(NsmbitPayloadRef *ref, const Packet *p)
{
    memset(ref, 0, sizeof(*ref));
    /* Contract: only TCP/UDP application payload is stored.  A non-TCP/UDP
     * match (ICMP, ARP, ...) is explicitly no_payload even if the packet has
     * unrelated payload bytes. */
    if (!PacketIsTCP(p) && !PacketIsUDP(p)) {
        ref->has_payload = false;
        ref->payload_len = 0;
        return;
    }
    if (p->payload_len == 0) {
        ref->has_payload = false;
        ref->payload_len = 0;
        return;
    }
    if (p->payload == NULL) {
        FatalError("nsmbit-alert: packet advertises payload_len=%u but payload pointer is NULL",
                (unsigned)p->payload_len);
    }

    ref->has_payload = true;
    ref->payload_len = p->payload_len;
    NsmbitSha256Hex(p->payload, p->payload_len, ref->sha256);

    if (g_prefix[0] == '\0') {
        if (snprintf(ref->key, sizeof(ref->key), "%s", ref->sha256) >= (int)sizeof(ref->key)) {
            FatalError("nsmbit-alert: object key too long");
        }
    } else {
        if (snprintf(ref->key, sizeof(ref->key), "%s/%s", g_prefix, ref->sha256) >=
                (int)sizeof(ref->key)) {
            FatalError("nsmbit-alert: object key too long");
        }
    }
    if (snprintf(ref->uri, sizeof(ref->uri), "s3://%s/%s", g_bucket, ref->key) >=
            (int)sizeof(ref->uri)) {
        FatalError("nsmbit-alert: object URI too long");
    }

    PersistPayload(ref->sha256, p->payload, p->payload_len);
    SCLogDebug("nsmbit-alert: payload persisted: sha256=%s size=%u", ref->sha256,
            (unsigned)ref->payload_len);
}

static void JbSetStringOrDie(SCJsonBuilder *js, const char *key, const char *value)
{
    if (!SCJbSetString(js, key, value)) {
        FatalError("nsmbit-alert: failed to add JSON field \"%s\"", key);
    }
}

static void JbSetUintOrDie(SCJsonBuilder *js, const char *key, uint64_t value)
{
    if (!SCJbSetUint(js, key, value)) {
        FatalError("nsmbit-alert: failed to add JSON field \"%s\"", key);
    }
}

static uint64_t NextEventId(char *out, size_t out_len, uint64_t flow_id, const PacketAlert *pa)
{
    struct timespec now;
    uint64_t epoch_usec;
    uint64_t seq;

    if (clock_gettime(CLOCK_REALTIME, &now) != 0) {
        FatalError("nsmbit-alert: clock_gettime failed: %s", strerror(errno));
    }
    epoch_usec = (uint64_t)now.tv_sec * 1000000ULL + (uint64_t)now.tv_nsec / 1000ULL;
    seq = ++g_event_seq;
    if (snprintf(out, out_len, "%" PRIu64 "-%" PRIu64 "-%u-%u-%" PRIu64, epoch_usec, flow_id,
                pa->s->id, pa->s->rev, seq) >= (int)out_len) {
        FatalError("nsmbit-alert: event_id buffer too small");
    }
    return seq;
}

static void EmitAlert(const Packet *p, const PacketAlert *pa, const NsmbitPayloadRef *ref,
        uint64_t flow_id)
{
    char event_id[256];
    SCJsonBuilder *js;
    char *line;
    size_t len;

    int lock_rc = pthread_mutex_lock(&g_alert_lock);
    if (lock_rc != 0) {
        FatalError("nsmbit-alert: cannot lock alert writer: %s", strerror(lock_rc));
    }

    js = CreateEveHeader(p, LOG_DIR_PACKET, "alert", NULL, NULL);
    if (js == NULL) {
        FatalError("nsmbit-alert: CreateEveHeader failed");
    }

    JbSetStringOrDie(js, "schema_version", NSMBIT_SCHEMA_VERSION);
    (void)NextEventId(event_id, sizeof(event_id), flow_id, pa);
    JbSetStringOrDie(js, "event_id", event_id);

    if (p->pcap_cnt == 0) {
        /* pcap_cnt is only emitted by CreateEveHeader when non-zero.  The
         * contract requires the field, so make live/pseudo packets explicit. */
        JbSetUintOrDie(js, "pcap_cnt", 0);
    }

    if (p->flow != NULL) {
        if (p->flow->alproto != ALPROTO_UNKNOWN) {
            const char *app_proto = AppProtoToString(p->flow->alproto);
            if (app_proto != NULL) {
                JbSetStringOrDie(js, "app_proto", app_proto);
            }
        }
        if (p->flowflags & FLOW_PKT_TOSERVER) {
            JbSetStringOrDie(js, "direction", "to_server");
        } else {
            JbSetStringOrDie(js, "direction", "to_client");
        }
    } else {
        JbSetUintOrDie(js, "flow_id", 0);
        JbSetStringOrDie(js, "direction", "unknown");
    }

    JbSetUintOrDie(js, "payload_size", (uint64_t)ref->payload_len);
    if (ref->has_payload) {
        JbSetStringOrDie(js, "payload_id", ref->sha256);
        JbSetStringOrDie(js, "payload_sha256", ref->sha256);
        JbSetStringOrDie(js, "minio_bucket", g_bucket);
        JbSetStringOrDie(js, "minio_key", ref->key);
        JbSetStringOrDie(js, "payload_minio_path", ref->uri);
        JbSetStringOrDie(js, "upload_status", "pending");
    } else {
        JbSetStringOrDie(js, "upload_status", "no_payload");
    }

    /* Reuse Suricata's own alert object builder so gid/signature_id/rev/
     * signature/category/severity/action and tx_id are not fabricated. */
    AlertJsonHeader(p, pa, js, 0, NULL, NULL);

    if (!SCJbClose(js)) {
        FatalError("nsmbit-alert: failed to close JSON alert object");
    }
    len = SCJbLen(js);
    if (len == 0) {
        FatalError("nsmbit-alert: generated an empty JSON alert");
    }
    line = malloc(len + 1);
    if (line == NULL) {
        FatalError("nsmbit-alert: out of memory serializing alert");
    }
    memcpy(line, SCJbPtr(js), len);
    line[len] = '\n';
    SCJbFree(js);

    if (WriteAll(g_alerts_fd, line, len + 1) != 0) {
        int saved = errno;
        free(line);
        FatalError("nsmbit-alert: writing alert to \"%s\" failed: %s", g_alerts_path,
                strerror(saved));
    }
    if (fsync(g_alerts_fd) != 0) {
        int saved = errno;
        free(line);
        FatalError("nsmbit-alert: fsync of alert log \"%s\" failed: %s", g_alerts_path,
                strerror(saved));
    }
    free(line);

    int unlock_rc = pthread_mutex_unlock(&g_alert_lock);
    if (unlock_rc != 0) {
        FatalError("nsmbit-alert: cannot unlock alert writer: %s", strerror(unlock_rc));
    }
}

static int NsmbitPacketLogger(ThreadVars *tv, void *thread_data, const Packet *p)
{
    NsmbitPayloadRef ref;
    uint64_t flow_id;

    (void)tv;
    (void)thread_data;

    if (p->alerts.cnt == 0) {
        return 0;
    }

    BuildPayloadRef(&ref, p);
    flow_id = (p->flow != NULL) ? FlowGetId(p->flow) : 0;

    for (uint16_t i = 0; i < p->alerts.cnt; i++) {
        const PacketAlert *pa = &p->alerts.alerts[i];
        if (pa->s == NULL) {
            SCLogWarning("nsmbit-alert: packet has alert entry without signature; skipping");
            continue;
        }
        EmitAlert(p, pa, &ref, flow_id);
    }
    return 0;
}

static bool NsmbitPacketCondition(ThreadVars *tv, void *thread_data, const Packet *p)
{
    (void)tv;
    (void)thread_data;
    return p->alerts.cnt > 0;
}

static TmEcode NsmbitThreadInit(ThreadVars *tv, const void *initdata, void **data)
{
    (void)tv;
    (void)initdata;
    *data = NULL;
    return TM_ECODE_OK;
}

static TmEcode NsmbitThreadDeinit(ThreadVars *tv, void *data)
{
    (void)tv;
    (void)data;
    return TM_ECODE_OK;
}

static void NsmbitPluginInit(void)
{
    const char *spool;
    const char *bucket;
    const char *prefix;

    if (g_initialized) {
        return;
    }

    CheckShaSelfTest();

    spool = EnvDefault("SPOOL_DIR", "/var/lib/suricata/spool");
    bucket = EnvDefault("S3_BUCKET", "nsmbit-alerts");
    prefix = EnvDefault("S3_PREFIX", "suricata");

    RequireAbsolutePath(spool, "SPOOL_DIR");
    ValidateBucket(bucket);
    NormalizePrefix(prefix, g_prefix, sizeof(g_prefix));

    if (strlen(spool) >= sizeof(g_spool_dir)) {
        FatalError("nsmbit-alert: SPOOL_DIR is too long");
    }
    snprintf(g_spool_dir, sizeof(g_spool_dir), "%s", spool);
    snprintf(g_bucket, sizeof(g_bucket), "%s", bucket);

    if (MakePath(g_payload_dir, sizeof(g_payload_dir), g_spool_dir, "payloads") != 0) {
        FatalError("nsmbit-alert: payload directory path too long");
    }
    if (MakePath(g_alerts_path, sizeof(g_alerts_path), g_spool_dir, "alerts.jsonl") != 0) {
        FatalError("nsmbit-alert: alerts path too long");
    }
    if (MakePath(g_ready_path, sizeof(g_ready_path), g_spool_dir, ".plugin-ready") != 0) {
        FatalError("nsmbit-alert: readiness path too long");
    }

    RequireExistingDir(g_spool_dir, "spool");
    EnsureDir(g_payload_dir, "payload");
    CheckSameFilesystem(g_spool_dir, g_payload_dir);
    SpoolSelfCheck();

    CleanAlertLogTail();

    g_alerts_fd =
            open(g_alerts_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0640);
    if (g_alerts_fd < 0) {
        FatalError("nsmbit-alert: cannot open alert log \"%s\": %s", g_alerts_path,
                strerror(errno));
    }
    if (fsync(g_alerts_fd) != 0) {
        FatalError("nsmbit-alert: fsync of alert log \"%s\" failed: %s", g_alerts_path,
                strerror(errno));
    }

    /* Register the packet logger while Suricata is still loading plugins.
     * OutputPacketLoggerRegister() runs later in PostConfLoadedSetup() and
     * OutputSetupActiveLoggers() later still in PreRunPostPrivsDropInit().
     * The active logger list is built from the packet logger list at that
     * point, so registering here is what makes this output active.
     * Registering from SCOnLoggingReady() is too late: the active list has
     * already been constructed and OutputLoggerLog() will never call us. */
    if (SCOutputRegisterPacketLogger(LOGGER_USER, "nsmbit-alert-json", NsmbitPacketLogger,
                NsmbitPacketCondition, NULL, NsmbitThreadInit, NsmbitThreadDeinit) != 0) {
        FatalError("nsmbit-alert: failed to register packet logger");
    }

    SCLogNotice("nsmbit-alert: initialized (spool=%s bucket=%s prefix=%s schema=%s)",
            g_spool_dir, g_bucket, g_prefix, NSMBIT_SCHEMA_VERSION);
    SCLogNotice("nsmbit-alert: registered as the only alert output");
    g_initialized = true;
}

static void NsmbitOnLoggingReady(void *arg)
{
    char ready_content[256];

    (void)arg;

    if (!g_initialized) {
        FatalError("nsmbit-alert: logging ready callback before plugin init");
    }

    /* The packet logger was registered during plugin init, before Suricata
     * built active_loggers.  This callback only publishes the readiness
     * marker.  SCOnLoggingReady() runs after PreRunPostPrivsDropInit(), so a
     * present marker shows the plugin init/registration path completed and
     * the engine reached logging-ready. */
    if (snprintf(ready_content, sizeof(ready_content),
                "schema_version=%s\nsuricata_version=%s\nspool=%s\nbucket=%s\nprefix=%s\n",
                NSMBIT_SCHEMA_VERSION, SC_PACKAGE_VERSION, g_spool_dir, g_bucket, g_prefix) >=
            (int)sizeof(ready_content)) {
        FatalError("nsmbit-alert: readiness marker content too long");
    }
    WriteFileDurable(g_ready_path, g_spool_dir, ready_content);

    SCLogNotice("nsmbit-alert: logging ready; readiness marker written");
}

static void NsmbitInit(void)
{
    if (g_initialized) {
        return;
    }
    if (SCRegisterOnLoggingReady(NsmbitOnLoggingReady, NULL) != 0) {
        FatalError("nsmbit-alert: failed to register logging-ready callback");
    }
    NsmbitPluginInit();
}

static const SCPlugin plugin_registration = {
    .version = SC_API_VERSION,
    .suricata_version = SC_PACKAGE_VERSION,
    .name = "nsmbit-alert-logger",
    .plugin_version = "1.0.0",
    .author = "nsmBit",
    .license = "GPL-2.0-only",
    .Init = NsmbitInit,
};

const SCPlugin *SCPluginRegister(void)
{
    return &plugin_registration;
}
