/* SPDX-License-Identifier: GPL-2.0-only
 *
 * nsmBit Suricata alert output plugin.
 *
 * This plugin is the only data-plane alert producer in the image.  For every
 * packet that matched one or more rules it:
 *
 *   1. selects evidence for the alert:
 *        - packet-level matches (UDP, or TCP without a stream/state match)
 *          use the *current packet's* application payload
 *          (`Packet.payload` / `payload_len`);
 *        - TCP stream/state matches (including flow-timeout pseudo packets)
 *          use the reassembled stream bytes Suricata actually inspected,
 *          read with StreamReassembleLog() from STREAM_BASE_OFFSET(stream);
 *          packet payload is only a fallback when the stream has no bytes.
 *          The inspected direction comes from the rule direction first
 *          (SIG_FLAG_TOSERVER -> client stream, SIG_FLAG_TOCLIENT -> server
 *          stream).  Only a rule without a single direction falls back to the
 *          alert packet's flowflags.  If neither source yields a single
 *          direction, no stream is read and the alert falls back to
 *          packet/no_payload instead of fabricating a stream.  Undirected
 *          rules cannot disambiguate an ACK-driven STATE_MATCH from
 *          PacketAlert alone, so directional rules are preferred;
 *   2. hashes and durably stores that evidence in the spool directory,
 *   3. writes one EVE-compatible JSON line per alert with the content
 *      addressed MinIO index and an upload status of `pending` (or
 *      `no_payload`).
 *
 * Every alert records how it matched (`match_type`: packet/stream/state),
 * whether a stream/state match had to fall back to packet/no_payload
 * (`fallback`), whether it was raised on a flow-timeout pseudo packet
 * (`pseudo`), and for stream evidence the explicit truncation/gap metadata
 * (`truncated_reason`, `stream_gap_bytes`, optional `gap_reason`).
 *
 * The evidence object is persisted with
 *   temp file -> write loop -> fsync(file) -> rename -> fsync(dir)
 * before the alert line is written.  The alert line is written and fsynced
 * under a process wide mutex.  Any write/fsync/rename failure is fatal:
 * Suricata exits non-zero instead of silently losing an alert.
 *
 * Stream evidence is capped by EVIDENCE_STREAM_MAX_BYTES (default 1 MiB,
 * matching stream.reassembly.depth, maximum 16 MiB).  Reaching the cap sets
 * payload_truncated=true and stops the reassembly callback.  Gaps between
 * reassembled blocks are represented with the same explicit
 * "[N bytes missing]" marker the official EVE alert stream logger uses.
 *
 * Startup cleanup is bounded: the alert-log tail is located by scanning
 * backwards from EOF in fixed-size blocks (never by allocating the whole
 * file), and stale payload temporary files left by a crash are removed only
 * when they match this plugin's own ".tmp-<pid>-<seq>" naming scheme.
 *
 * Standard EVE, fast, Lua and file-store outputs are disabled in
 * suricata.yaml; this plugin must remain the single alert path.
 */

#include "suricata-common.h"
#include "suricata-plugin.h"

#include "app-layer-protos.h"
#include "decode.h"
#include "detect.h"
#include "flow.h"
#include "rust.h"
#include "output.h"
#include "output-packet.h"
#include "output-json.h"
#include "output-json-alert.h"
#include "stream-tcp.h"
#include "util-debug.h"

#include <errno.h>
#include <dirent.h>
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
#define NSMBIT_DEFAULT_STREAM_MAX_BYTES (1024ULL * 1024ULL)
#define NSMBIT_DEFAULT_STREAM_MAX_BYTES_STR "1048576"
/* Hard upper bound so a typo/over-large EVIDENCE_STREAM_MAX_BYTES cannot make
 * a single alert consume or write unbounded spool space. */
#define NSMBIT_MAX_STREAM_MAX_BYTES (16ULL * 1024ULL * 1024ULL)
#define NSMBIT_MAX_PATH 4096
#define NSMBIT_MAX_BUCKET 256
#define NSMBIT_MAX_PREFIX 512
/* Fixed window for the backwards alert-log tail scan. */
#define NSMBIT_TAIL_SCAN_BLOCK 65536U

typedef struct NsmbitPayloadRef_ {
    bool has_payload;
    uint64_t payload_size;
    /* "packet", "stream" or "none" */
    const char *source;
    /* Only set for source == "stream". */
    const char *stream_direction;
    uint64_t stream_offset;
    uint64_t stream_gap_bytes;
    bool truncated;
    char sha256[65];
    char key[NSMBIT_MAX_PREFIX + 80];
    char uri[NSMBIT_MAX_BUCKET + NSMBIT_MAX_PREFIX + 96];
} NsmbitPayloadRef;

/* State for streaming reassembled evidence into a temporary content-addressed
 * object.  Only used on the thread that processes the alert packet. */
typedef struct NsmbitEvidenceWriter_ {
    int fd;
    bool tmp_open;
    char tmp_path[NSMBIT_MAX_PATH];
    NsmbitSha256Ctx sha;
    uint64_t size;
    uint64_t limit;
    uint64_t next_offset;
    uint64_t gap_bytes;
    bool has_data;
    bool truncated;
} NsmbitEvidenceWriter;

/* Direction of the stream whose reassembled bytes were inspected.  This is
 * deliberately separate from the alert packet's direction: a STATE_MATCH can
 * be raised on a server ACK (to_client packet) that advances the client
 * stream. */
typedef enum NsmbitStreamDirection_ {
    NSMBIT_STREAM_DIR_UNKNOWN = 0,
    NSMBIT_STREAM_DIR_TO_SERVER,
    NSMBIT_STREAM_DIR_TO_CLIENT,
} NsmbitStreamDirection;

/* How the alert matched.  Derived from PacketAlert.flags and reported as
 * match_type in the alert JSON. */
typedef enum NsmbitMatchType_ {
    NSMBIT_MATCH_PACKET = 0,
    NSMBIT_MATCH_STREAM,
    NSMBIT_MATCH_STATE,
} NsmbitMatchType;

static pthread_mutex_t g_alert_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_initialized = false;
static int g_alerts_fd = -1;
static uint64_t g_event_seq = 0;
static uint64_t g_tmp_seq = 0;
static uint64_t g_stream_max_bytes = NSMBIT_DEFAULT_STREAM_MAX_BYTES;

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

/**
 * Parse EVIDENCE_STREAM_MAX_BYTES.  Only a positive decimal byte count is
 * accepted; an empty, signed, non-numeric or overflowing value is fatal so a
 * typo cannot silently disable the evidence cap.  Values above the 16 MiB
 * hard cap are also fatal: an accidentally huge value would let one alert
 * fill the spool.
 */
static uint64_t ParseStreamMaxBytes(const char *raw)
{
    unsigned long long value;
    char *end = NULL;

    if (raw == NULL || raw[0] == '\0') {
        FatalError("nsmbit-alert: EVIDENCE_STREAM_MAX_BYTES must be a positive integer");
    }
    for (const char *p = raw; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') {
            FatalError("nsmbit-alert: EVIDENCE_STREAM_MAX_BYTES must be a positive integer, got "
                       "\"%s\"",
                    raw);
        }
    }
    errno = 0;
    value = strtoull(raw, &end, 10);
    if (errno != 0 || end == raw || *end != '\0' || value == 0) {
        FatalError("nsmbit-alert: EVIDENCE_STREAM_MAX_BYTES must be a positive integer, got "
                   "\"%s\"",
                raw);
    }
    if ((uint64_t)value > NSMBIT_MAX_STREAM_MAX_BYTES) {
        FatalError("nsmbit-alert: EVIDENCE_STREAM_MAX_BYTES must be <= %llu, got \"%s\"",
                (unsigned long long)NSMBIT_MAX_STREAM_MAX_BYTES, raw);
    }
    return (uint64_t)value;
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

/**
 * Create a unique temporary payload object inside the payload directory.
 * The caller owns the returned fd and must rename or unlink tmp_path.
 */
static int OpenTempPayloadFile(char *tmp_path, size_t tmp_len)
{
    for (int attempt = 0; attempt < 16; attempt++) {
        uint64_t seq = __atomic_add_fetch(&g_tmp_seq, 1, __ATOMIC_RELAXED);
        int fd;

        if (snprintf(tmp_path, tmp_len, "%s/.tmp-%ld-%" PRIu64, g_payload_dir,
                    (long)getpid(), seq) >= (int)tmp_len) {
            FatalError("nsmbit-alert: temporary payload path too long");
        }
        fd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd >= 0) {
            return fd;
        }
        if (errno != EEXIST) {
            FatalError("nsmbit-alert: cannot create temporary payload \"%s\": %s", tmp_path,
                    strerror(errno));
        }
    }
    FatalError("nsmbit-alert: cannot allocate temporary payload file in \"%s\"", g_payload_dir);
    return -1;
}

static void PersistPayload(const char *sha256_hex, const uint8_t *payload, size_t payload_len)
{
    char final_path[NSMBIT_MAX_PATH];
    char tmp_path[NSMBIT_MAX_PATH];
    int fd = -1;

    if (MakePath(final_path, sizeof(final_path), g_payload_dir, sha256_hex) != 0) {
        FatalError("nsmbit-alert: payload path too long");
    }

    fd = OpenTempPayloadFile(tmp_path, sizeof(tmp_path));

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

/**
 * Match only this plugin's temporary payload names: ".tmp-<digits>-<digits>"
 * (see OpenTempPayloadFile).  Anything else in the payload directory is left
 * untouched so startup cleanup can never delete a content-addressed object or
 * an unrelated file.
 */
static bool IsOwnTempPayloadName(const char *name)
{
    const char *p = name;

    if (strncmp(p, ".tmp-", 5) != 0) {
        return false;
    }
    p += 5;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9') {
        p++;
    }
    if (*p != '-') {
        return false;
    }
    p++;
    if (*p < '0' || *p > '9') {
        return false;
    }
    while (*p >= '0' && *p <= '9') {
        p++;
    }
    return *p == '\0';
}

/**
 * Remove stale payload temp files left by a crash/SIGKILL.
 *
 * Only names produced by OpenTempPayloadFile are removed.  A failure to list
 * or unlink one of our own temp files is fatal: silently leaving unbounded
 * temp debris in the spool would hide a real spool/permission failure.
 */
static void CleanStaleTempPayloads(void)
{
    DIR *dir = NULL;
    struct dirent *entry = NULL;
    unsigned removed = 0;

    dir = opendir(g_payload_dir);
    if (dir == NULL) {
        FatalError("nsmbit-alert: cannot open payload directory \"%s\" for temp cleanup: %s",
                g_payload_dir, strerror(errno));
    }

    for (;;) {
        char path[NSMBIT_MAX_PATH];

        errno = 0;
        entry = readdir(dir);
        if (entry == NULL) {
            if (errno != 0) {
                int saved = errno;
                closedir(dir);
                FatalError("nsmbit-alert: cannot read payload directory \"%s\" for temp "
                        "cleanup: %s", g_payload_dir, strerror(saved));
            }
            break;
        }
        if (!IsOwnTempPayloadName(entry->d_name)) {
            continue;
        }
        if (MakePath(path, sizeof(path), g_payload_dir, entry->d_name) != 0) {
            closedir(dir);
            FatalError("nsmbit-alert: stale temp payload path too long in \"%s\"", g_payload_dir);
        }
        if (unlink(path) != 0 && errno != ENOENT) {
            int saved = errno;
            closedir(dir);
            FatalError("nsmbit-alert: cannot remove stale temp payload \"%s\": %s", path,
                    strerror(saved));
        }
        removed++;
    }

    if (closedir(dir) != 0) {
        FatalError("nsmbit-alert: close of payload directory \"%s\" failed: %s",
                g_payload_dir, strerror(errno));
    }
    if (removed > 0) {
        SCLogNotice("nsmbit-alert: removed %u stale payload temp file(s) from \"%s\"", removed,
                g_payload_dir);
        FsyncDirOrDie(g_payload_dir, "payload");
    }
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
 * The last newline is located by scanning BACKWARDS from EOF in fixed-size
 * blocks.  Memory use is therefore bounded by NSMBIT_TAIL_SCAN_BLOCK
 * regardless of how large the append-only alert log has grown; the whole file
 * is never allocated.
 *
 * This runs on startup (PluginInit) and after any crash, not only in normal
 * operation, so a partially written alert line cannot leave a corrupt durable
 * log.
 */
static void CleanAlertLogTail(void)
{
    int fd = -1;
    int wfd = -1;
    uint64_t bytes = 0;
    uint64_t complete_len = 0;
    uint64_t end = 0;
    bool found = false;
    uint8_t *block = NULL;
    const size_t block_size = NSMBIT_TAIL_SCAN_BLOCK;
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
    bytes = (uint64_t)st.st_size;

    block = malloc(block_size);
    if (block == NULL) {
        close(fd);
        FatalError("nsmbit-alert: cannot allocate %zu byte tail scan buffer: %s",
                block_size, strerror(ENOMEM));
    }

    /* Walk backwards until the last '\n' is found.  A short read (EOF before
     * the stat size) means the file changed underneath us: abort instead of
     * guessing which bytes are complete and risk deleting complete lines. */
    end = bytes;
    while (end > 0 && !found) {
        uint64_t start = end > (uint64_t)block_size ? end - (uint64_t)block_size : 0;
        size_t want = (size_t)(end - start);
        size_t got = 0;

        if (lseek(fd, (off_t)start, SEEK_SET) == (off_t)-1) {
            int saved = errno;
            free(block);
            close(fd);
            FatalError("nsmbit-alert: cannot seek alert log for tail cleanup: %s",
                    strerror(saved));
        }
        while (got < want) {
            ssize_t n = read(fd, block + got, want - got);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                int saved = errno;
                free(block);
                close(fd);
                FatalError("nsmbit-alert: cannot read alert log for tail cleanup: %s",
                        strerror(saved));
            }
            if (n == 0) {
                break;
            }
            got += (size_t)n;
        }
        if (got != want) {
            free(block);
            close(fd);
            FatalError("nsmbit-alert: short read of alert log (expected %zu bytes, got %zu); "
                    "refusing to truncate", want, got);
        }

        for (size_t i = got; i > 0; i--) {
            if (block[i - 1] == '\n') {
                complete_len = start + (uint64_t)i;
                found = true;
                break;
            }
        }
        end = start;
    }

    free(block);
    block = NULL;

    if (close(fd) != 0) {
        FatalError("nsmbit-alert: close of alert log after reading failed: %s",
                strerror(errno));
    }
    fd = -1;

    /* found == false means the whole file is one unterminated line. */
    if (found && complete_len == bytes) {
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
        FatalError("nsmbit-alert: cannot truncate alert log \"%s\" to %" PRIu64 " bytes: %s",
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

    SCLogWarning("nsmbit-alert: truncated %" PRIu64 " trailing bytes from alerts.jsonl "
            "(last partial line removed)", bytes - complete_len);
    FsyncDirOrDie(g_spool_dir, "spool");
}

/**
 * Fill the content-addressed object fields shared by packet and stream
 * evidence.  The caller owns has_payload/payload_size/source.
 */
static void SetObjectRef(NsmbitPayloadRef *ref, const char *sha256_hex)
{
    memcpy(ref->sha256, sha256_hex, sizeof(ref->sha256));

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
}

/**
 * Build the content-addressed packet-payload reference for one packet.
 *
 * Contract: only the *current packet's* TCP/UDP application payload is
 * persisted.  A non-TCP/UDP match (ICMP, ARP, ...) is explicitly no_payload
 * even if the packet carries unrelated bytes, and a zero-length application
 * payload is no_payload as well.  The payload object is written (durably,
 * before any alert line) at most once per packet, so several alerts from the
 * same packet share one content-addressed object.
 */
static void BuildPacketRef(NsmbitPayloadRef *ref, const Packet *p)
{
    char sha256_hex[65];

    memset(ref, 0, sizeof(*ref));
    ref->source = "none";
    /* Contract: only TCP/UDP application payload is stored.  A non-TCP/UDP
     * match (ICMP, ARP, ...) is explicitly no_payload even if the packet has
     * unrelated payload bytes. */
    if (!PacketIsTCP(p) && !PacketIsUDP(p)) {
        return;
    }
    if (p->payload_len == 0) {
        return;
    }
    if (p->payload == NULL) {
        FatalError("nsmbit-alert: packet advertises payload_len=%u but payload pointer is NULL",
                (unsigned)p->payload_len);
    }

    ref->payload_size = p->payload_len;
    NsmbitSha256Hex(p->payload, p->payload_len, sha256_hex);
    SetObjectRef(ref, sha256_hex);

    PersistPayload(sha256_hex, p->payload, p->payload_len);
    ref->has_payload = true;
    ref->source = "packet";
    ref->truncated = false;
    SCLogDebug("nsmbit-alert: packet payload persisted: sha256=%s size=%" PRIu64, sha256_hex,
            ref->payload_size);
}

static void DigestToHex(const uint8_t digest[32], char out[65])
{
    static const char hex[] = "0123456789abcdef";

    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = hex[digest[i] >> 4];
        out[i * 2 + 1] = hex[digest[i] & 0x0fU];
    }
    out[64] = '\0';
}

static void EvidenceWriterInit(NsmbitEvidenceWriter *w, uint64_t base_offset)
{
    memset(w, 0, sizeof(*w));
    w->fd = -1;
    w->limit = g_stream_max_bytes;
    w->next_offset = base_offset;
    NsmbitSha256Init(&w->sha);
}

static void EvidenceDiscardTmp(NsmbitEvidenceWriter *w)
{
    if (!w->tmp_open) {
        return;
    }
    if (close(w->fd) != 0) {
        int saved = errno;
        w->fd = -1;
        w->tmp_open = false;
        FatalError("nsmbit-alert: close of stream evidence \"%s\" failed: %s", w->tmp_path,
                strerror(saved));
    }
    w->fd = -1;
    w->tmp_open = false;
    if (unlink(w->tmp_path) != 0) {
        FatalError("nsmbit-alert: cannot remove empty stream evidence \"%s\": %s", w->tmp_path,
                strerror(errno));
    }
}

static void EvidenceEnsureTmp(NsmbitEvidenceWriter *w)
{
    if (w->tmp_open) {
        return;
    }
    w->fd = OpenTempPayloadFile(w->tmp_path, sizeof(w->tmp_path));
    w->tmp_open = true;
}

/**
 * Append bytes to the stream evidence object, respecting the configured cap.
 *
 * Returns 1 when the cap was reached (callback must stop), 0 otherwise.
 * A short write at the cap sets truncated so the alert states that the
 * evidence is incomplete; the stored object is never larger than the cap.
 * stream_data distinguishes real reassembled bytes from a gap marker so an
 * alert cannot claim stream evidence when only marker text fits.
 */
static int EvidenceWrite(NsmbitEvidenceWriter *w, const uint8_t *data, size_t len, bool stream_data)
{
    size_t take;

    if (len == 0) {
        return 0;
    }
    if (w->size >= w->limit) {
        w->truncated = true;
        return 1;
    }

    take = len;
    if ((uint64_t)take > w->limit - w->size) {
        take = (size_t)(w->limit - w->size);
    }
    EvidenceEnsureTmp(w);
    if (WriteAll(w->fd, data, take) != 0) {
        int saved = errno;
        if (w->tmp_open) {
            close(w->fd);
            unlink(w->tmp_path);
            w->fd = -1;
            w->tmp_open = false;
        }
        FatalError("nsmbit-alert: cannot write stream evidence: %s", strerror(saved));
    }

    NsmbitSha256Update(&w->sha, data, take);
    w->size += take;
    if (stream_data && take > 0) {
        w->has_data = true;
    }
    if (take < len) {
        w->truncated = true;
        return 1;
    }
    return 0;
}

/**
 * Callback for StreamReassembleLog().
 *
 * input_offset is the absolute stream offset of this block.  Gaps are marked
 * with the same "[N bytes missing]" text used by the official EVE alert stream
 * logger (src/output-json-alert.c, AlertJsonStreamDataCallback).  Overlapping
 * blocks are de-duplicated so a retransmission cannot duplicate evidence.
 */
static int NsmbitStreamEvidenceCallback(
        void *cb_data, const uint8_t *input, const uint32_t input_len, const uint64_t input_offset)
{
    NsmbitEvidenceWriter *w = cb_data;
    size_t skip = 0;

    if (w->size >= w->limit) {
        w->truncated = true;
        return 1;
    }
    if (input_len == 0) {
        return 0;
    }

    if (input_offset > w->next_offset) {
        const uint64_t gap = input_offset - w->next_offset;
        char marker[64];
        int written;

        w->gap_bytes += gap;
        written = snprintf(marker, sizeof(marker), "[%" PRIu64 " bytes missing]", gap);
        if (written < 0 || (size_t)written >= sizeof(marker)) {
            FatalError("nsmbit-alert: stream gap marker too long");
        }
        if (EvidenceWrite(w, (const uint8_t *)marker, (size_t)written, false) != 0) {
            return 1;
        }
    } else if (input_offset < w->next_offset) {
        uint64_t covered = w->next_offset - input_offset;
        if (covered >= input_len) {
            return 0; /* fully overlapping retransmission */
        }
        skip = (size_t)covered;
    }

    if (EvidenceWrite(w, input + skip, (size_t)input_len - skip, true) != 0) {
        return 1;
    }
    w->next_offset = input_offset + input_len;
    return 0;
}

/**
 * Finish stream evidence: fsync + rename into the content-addressed payload
 * directory.  Empty evidence remains no_payload so the caller can fall back to
 * the current packet (and then to none).  truncated is only set when the byte
 * cap was reached.
 */
static void FinalizeStreamRef(NsmbitEvidenceWriter *w, NsmbitPayloadRef *ref,
        const char *stream_direction, uint64_t base_offset)
{
    char final_path[NSMBIT_MAX_PATH];
    char sha256_hex[65];
    uint8_t digest[32];

    ref->source = "none";
    ref->has_payload = false;
    ref->payload_size = 0;
    ref->truncated = false;
    ref->stream_direction = NULL;
    ref->stream_offset = 0;
    ref->stream_gap_bytes = 0;

    if (!w->tmp_open || w->size == 0 || !w->has_data) {
        EvidenceDiscardTmp(w);
        return;
    }

    if (fsync(w->fd) != 0) {
        int saved = errno;
        close(w->fd);
        unlink(w->tmp_path);
        w->fd = -1;
        w->tmp_open = false;
        FatalError("nsmbit-alert: fsync of stream evidence failed: %s", strerror(saved));
    }
    if (close(w->fd) != 0) {
        int saved = errno;
        unlink(w->tmp_path);
        w->fd = -1;
        w->tmp_open = false;
        FatalError("nsmbit-alert: close of stream evidence failed: %s", strerror(saved));
    }
    w->fd = -1;
    w->tmp_open = false;

    NsmbitSha256Final(&w->sha, digest);
    DigestToHex(digest, sha256_hex);

    if (MakePath(final_path, sizeof(final_path), g_payload_dir, sha256_hex) != 0) {
        unlink(w->tmp_path);
        FatalError("nsmbit-alert: stream evidence path too long");
    }
    if (rename(w->tmp_path, final_path) != 0) {
        int saved = errno;
        unlink(w->tmp_path);
        FatalError("nsmbit-alert: rename stream evidence to %s failed: %s", sha256_hex,
                strerror(saved));
    }
    FsyncDirOrDie(g_payload_dir, "payload");

    ref->has_payload = true;
    ref->payload_size = w->size;
    ref->source = "stream";
    ref->stream_direction = stream_direction;
    ref->stream_offset = base_offset;
    ref->stream_gap_bytes = w->gap_bytes;
    ref->truncated = w->truncated;
    SetObjectRef(ref, sha256_hex);

    SCLogDebug("nsmbit-alert: stream evidence persisted: sha256=%s size=%" PRIu64
               " truncated=%s direction=%s",
            sha256_hex, ref->payload_size, ref->truncated ? "true" : "false", stream_direction);
}

/**
 * Resolve the stream direction the rule inspected.  Suricata sets
 * SIG_FLAG_TOSERVER for rules restricted to the client->server direction
 * (flow:to_server and request-side app hooks) and SIG_FLAG_TOCLIENT for the
 * server->client direction.  A rule with both flags (bidirectional "<>" or
 * no directional keyword) or neither flag does not name a single stream.
 */
static bool RuleStreamDirection(const PacketAlert *pa, NsmbitStreamDirection *direction)
{
    bool to_server;
    bool to_client;

    if (pa == NULL || pa->s == NULL) {
        return false;
    }
    to_server = (pa->s->flags & SIG_FLAG_TOSERVER) != 0;
    to_client = (pa->s->flags & SIG_FLAG_TOCLIENT) != 0;
    if (to_server == to_client) {
        return false;
    }
    *direction = to_server ? NSMBIT_STREAM_DIR_TO_SERVER : NSMBIT_STREAM_DIR_TO_CLIENT;
    return true;
}

/**
 * Resolve the alert packet's direction.  This is only a fallback when the rule
 * does not itself name one direction; an ACK packet can advance the opposing
 * stream, so packet direction alone is not enough for STATE_MATCH alerts.
 */
static bool PacketStreamDirection(const Packet *p, NsmbitStreamDirection *direction)
{
    bool to_server = (p->flowflags & FLOW_PKT_TOSERVER) != 0;
    bool to_client = (p->flowflags & FLOW_PKT_TOCLIENT) != 0;

    if (to_server == to_client) {
        return false;
    }
    *direction = to_server ? NSMBIT_STREAM_DIR_TO_SERVER : NSMBIT_STREAM_DIR_TO_CLIENT;
    return true;
}

/**
 * Direction of the stream whose bytes produced this alert.  Rule direction is
 * authoritative; packet flowflags are used only for rules that are
 * bidirectional/undirected.  If neither yields one direction, the caller must
 * not read a stream at all.
 *
 * PacketAlert in Suricata 8.0.8 carries no "inspected stream direction" field,
 * so an undirected rule that raises STATE_MATCH on an ACK packet cannot be
 * disambiguated from PacketAlert alone.  Such rules should declare
 * flow:to_server/flow:to_client to get authoritative evidence direction.
 */
static bool InspectedStreamDirection(
        const Packet *p, const PacketAlert *pa, NsmbitStreamDirection *direction)
{
    if (RuleStreamDirection(pa, direction)) {
        return true;
    }
    return PacketStreamDirection(p, direction);
}

/**
 * Read the TCP stream Suricata inspected for this alert and persist it as
 * stream evidence.  The caller resolves direction from the rule (falling back
 * to the packet only for undirected rules), so a STATE_MATCH raised on a
 * server ACK reads the client stream it actually inspected instead of the
 * server stream named by the alert packet.  Non-TCP flows and unknown
 * directions never call the reassembly API; they fall back to packet/none.
 */
static void BuildStreamRef(
        NsmbitPayloadRef *ref, const Packet *p, NsmbitStreamDirection direction)
{
    const TcpSession *ssn;
    const TcpStream *stream;
    const char *direction_name;
    uint64_t base_offset;
    uint64_t progress = 0;
    bool eof;
    NsmbitEvidenceWriter writer;

    memset(ref, 0, sizeof(*ref));
    ref->source = "none";

    if (direction != NSMBIT_STREAM_DIR_TO_SERVER &&
            direction != NSMBIT_STREAM_DIR_TO_CLIENT) {
        return;
    }
    if (p->proto != IPPROTO_TCP || p->flow == NULL || p->flow->proto != IPPROTO_TCP ||
            p->flow->protoctx == NULL) {
        return;
    }

    ssn = p->flow->protoctx;
    stream = direction == NSMBIT_STREAM_DIR_TO_SERVER ? &ssn->client : &ssn->server;
    direction_name = direction == NSMBIT_STREAM_DIR_TO_SERVER ? "to_server" : "to_client";
    base_offset = STREAM_BASE_OFFSET(stream);
    /* Detection uses eof=true only for the flow-timeout pseudo packet
     * (StreamReassembleRaw in stream-tcp-reassemble.c), which makes the
     * acked-boundary check irrelevant and lets the evidence include the data
     * that was actually inspected at timeout. */
    eof = (p->flags & PKT_PSEUDO_STREAM_END) != 0;

    EvidenceWriterInit(&writer, base_offset);
    (void)StreamReassembleLog(
            ssn, stream, NsmbitStreamEvidenceCallback, &writer, base_offset, &progress, eof);
    FinalizeStreamRef(&writer, ref, direction_name, base_offset);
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

static void JbSetBoolOrDie(SCJsonBuilder *js, const char *key, bool value)
{
    if (!SCJbSetBool(js, key, value)) {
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
        uint64_t flow_id, const char *match_type, bool fallback)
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
        if ((p->flowflags & FLOW_PKT_TOSERVER) && !(p->flowflags & FLOW_PKT_TOCLIENT)) {
            JbSetStringOrDie(js, "direction", "to_server");
        } else if ((p->flowflags & FLOW_PKT_TOCLIENT) &&
                   !(p->flowflags & FLOW_PKT_TOSERVER)) {
            JbSetStringOrDie(js, "direction", "to_client");
        } else {
            /* Neither (or both) flow direction flags set: the direction is not
             * determinable.  Report unknown instead of silently defaulting a
             * real alert to to_client. */
            JbSetStringOrDie(js, "direction", "unknown");
        }
    } else {
        JbSetUintOrDie(js, "flow_id", 0);
        JbSetStringOrDie(js, "direction", "unknown");
    }

    JbSetStringOrDie(js, "match_type", match_type != NULL ? match_type : "packet");
    JbSetBoolOrDie(js, "fallback", fallback);
    JbSetBoolOrDie(js, "pseudo", (p->flags & PKT_PSEUDO_STREAM_END) != 0);

    JbSetStringOrDie(js, "payload_source", ref->source != NULL ? ref->source : "none");
    JbSetUintOrDie(js, "payload_size", ref->payload_size);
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
    if (ref->source != NULL && strcmp(ref->source, "stream") == 0) {
        JbSetStringOrDie(js, "stream_direction",
                ref->stream_direction != NULL ? ref->stream_direction : "unknown");
        JbSetBoolOrDie(js, "payload_truncated", ref->truncated);
        if (ref->truncated) {
            JbSetStringOrDie(js, "truncated_reason", "stream_cap");
        }
        JbSetUintOrDie(js, "stream_offset", ref->stream_offset);
        JbSetUintOrDie(js, "stream_gap_bytes", ref->stream_gap_bytes);
        if (ref->stream_gap_bytes > 0) {
            JbSetStringOrDie(js, "gap_reason", "stream_gap");
        }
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

static NsmbitMatchType AlertMatchType(const PacketAlert *pa)
{
    /* STREAM_MATCH covers raw stream payload matches; STATE_MATCH covers
     * app-layer/frame matches.  Everything else is a packet-level match. */
    if ((pa->flags & PACKET_ALERT_FLAG_STREAM_MATCH) != 0) {
        return NSMBIT_MATCH_STREAM;
    }
    if ((pa->flags & PACKET_ALERT_FLAG_STATE_MATCH) != 0) {
        return NSMBIT_MATCH_STATE;
    }
    return NSMBIT_MATCH_PACKET;
}

static const char *MatchTypeName(NsmbitMatchType match_type)
{
    switch (match_type) {
        case NSMBIT_MATCH_STREAM:
            return "stream";
        case NSMBIT_MATCH_STATE:
            return "state";
        case NSMBIT_MATCH_PACKET:
            break;
    }
    return "packet";
}

static bool MatchTypeWantsStreamEvidence(NsmbitMatchType match_type)
{
    return match_type == NSMBIT_MATCH_STREAM || match_type == NSMBIT_MATCH_STATE;
}

static int NsmbitPacketLogger(ThreadVars *tv, void *thread_data, const Packet *p)
{
    NsmbitPayloadRef packet_ref;
    /* Index 0 is the client stream (to_server), index 1 the server stream
     * (to_client).  Alerts on the same packet can name different rule
     * directions, so each direction is built at most once independently. */
    NsmbitPayloadRef stream_refs[2];
    bool packet_built = false;
    bool stream_built[2] = {false, false};
    uint64_t flow_id;

    (void)tv;
    (void)thread_data;

    if (p->alerts.cnt == 0) {
        return 0;
    }

    flow_id = (p->flow != NULL) ? FlowGetId(p->flow) : 0;

    for (uint16_t i = 0; i < p->alerts.cnt; i++) {
        const PacketAlert *pa = &p->alerts.alerts[i];
        const NsmbitPayloadRef *ref = NULL;
        NsmbitMatchType match_type;
        bool wants_stream;
        bool fallback;

        if (pa->s == NULL) {
            SCLogWarning("nsmbit-alert: packet has alert entry without signature; skipping");
            continue;
        }

        match_type = AlertMatchType(pa);
        wants_stream = MatchTypeWantsStreamEvidence(match_type);

        /* Stream/state matches are matched on the reassembled stream, so the
         * stream the rule inspected is the primary evidence.  Packet-level
         * matches, and stream matches whose stream is empty or whose inspected
         * direction is indeterminate, use the current packet.  Each source is
         * built at most once per packet/direction; every alert still gets its
         * own event_id and only references the object for its own flags. */
        if (wants_stream) {
            NsmbitStreamDirection direction;

            if (InspectedStreamDirection(p, pa, &direction)) {
                const size_t slot = direction == NSMBIT_STREAM_DIR_TO_SERVER ? 0U : 1U;

                if (!stream_built[slot]) {
                    BuildStreamRef(&stream_refs[slot], p, direction);
                    stream_built[slot] = true;
                }
                if (stream_refs[slot].has_payload) {
                    ref = &stream_refs[slot];
                }
            }
        }
        if (ref == NULL) {
            if (!packet_built) {
                BuildPacketRef(&packet_ref, p);
                packet_built = true;
            }
            if (packet_ref.has_payload) {
                ref = &packet_ref;
            }
        }
        if (ref == NULL) {
            /* Both sources empty: packet_ref is already the explicit "none"
             * reference (source="none", payload_size=0, no object). */
            ref = &packet_ref;
        }

        /* A stream/state match that could not use stream evidence must say so
         * instead of looking like a native packet match. */
        fallback = wants_stream && (ref->source == NULL || strcmp(ref->source, "stream") != 0);

        EmitAlert(p, pa, ref, flow_id, MatchTypeName(match_type), fallback);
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
    const char *stream_max;

    if (g_initialized) {
        return;
    }

    CheckShaSelfTest();

    spool = EnvDefault("SPOOL_DIR", "/var/lib/suricata/spool");
    bucket = EnvDefault("S3_BUCKET", "nsmbit-alerts");
    prefix = EnvDefault("S3_PREFIX", "suricata");
    stream_max = EnvDefault("EVIDENCE_STREAM_MAX_BYTES", NSMBIT_DEFAULT_STREAM_MAX_BYTES_STR);

    RequireAbsolutePath(spool, "SPOOL_DIR");
    ValidateBucket(bucket);
    NormalizePrefix(prefix, g_prefix, sizeof(g_prefix));
    g_stream_max_bytes = ParseStreamMaxBytes(stream_max);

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

    /* Remove crash-left payload temp files before any new alert is written, so
     * the spool does not accumulate untracked non-content-addressed debris. */
    CleanStaleTempPayloads();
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

    SCLogNotice("nsmbit-alert: initialized (spool=%s bucket=%s prefix=%s schema=%s "
                "stream_evidence_max=%" PRIu64 ")",
            g_spool_dir, g_bucket, g_prefix, NSMBIT_SCHEMA_VERSION, g_stream_max_bytes);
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
