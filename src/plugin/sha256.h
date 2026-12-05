/* SPDX-License-Identifier: GPL-2.0-only
 *
 * Self-contained SHA-256 implementation for the nsmBit Suricata alert
 * logger.  The plugin must not depend on any crypto library that may or may
 * not be present in the runtime image, so this small implementation is kept
 * in-tree.
 */

#ifndef NSMBIT_SHA256_H
#define NSMBIT_SHA256_H

#include <stddef.h>
#include <stdint.h>

typedef struct NsmbitSha256Ctx_ {
    uint32_t state[8];
    uint64_t total;
    uint8_t block[64];
    size_t block_len;
} NsmbitSha256Ctx;

void NsmbitSha256Init(NsmbitSha256Ctx *ctx);
void NsmbitSha256Update(NsmbitSha256Ctx *ctx, const void *data, size_t len);
void NsmbitSha256Final(NsmbitSha256Ctx *ctx, uint8_t out[32]);

/* Convenience helper: hash a memory buffer and render lowercase hex. */
void NsmbitSha256Hex(const void *data, size_t len, char out[65]);

#endif /* NSMBIT_SHA256_H */
