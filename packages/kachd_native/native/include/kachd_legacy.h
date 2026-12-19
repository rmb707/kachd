/*
 * kachd_legacy: read-only reader for legacy Kachd DM history
 * (format "webcrypto-x25519-aesgcm-v1"). ABI version 1.
 *
 * Licensed under the Apache 2.0 + NO CLAUDE License (ANC-1.0; see LICENSE).
 */
#ifndef KACHD_LEGACY_H
#define KACHD_LEGACY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Handles one UTF-8 JSON request and returns an owned UTF-8 JSON response.
 *
 * Contract (not checkable by the library):
 *   - if input != NULL and 0 < len <= 131072, input points to len readable
 *     bytes for the duration of the call;
 *   - out_len is NULL or points to a writable size_t.
 *
 * Returns NULL only when out_len is NULL. Otherwise *out_len is set and the
 * returned buffer (never empty) must be released with kachd_legacy_free
 * using the same pointer and *out_len. Never free it with any other
 * allocator. A NULL input, len == 0 or len > 131072 yields an
 * "invalid_input" response without reading input.
 *
 * The request may contain the recovery phrase: zeroize the input buffer
 * before freeing it.
 */
uint8_t *kachd_legacy_call(const uint8_t *input, size_t len, size_t *out_len);

/*
 * Zeroizes and frees a buffer returned by kachd_legacy_call. NULL is a
 * no-op. Each buffer must be freed exactly once and not used afterwards.
 */
void kachd_legacy_free(uint8_t *output, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KACHD_LEGACY_H */
