/*
 * kachd_secure: native MLS transaction engine over the secure-core spike
 * (OpenMLS 0.9). ABI version 1. Integration candidate; not audited.
 *
 * Licensed under the Apache 2.0 + NO CLAUDE License (ANC-1.0; see LICENSE).
 */
#ifndef KACHD_SECURE_H
#define KACHD_SECURE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Handles one UTF-8 JSON request and returns an owned UTF-8 JSON response.
 * Synchronous; calls are serialized internally (run it off the UI thread).
 *
 * Contract (not checkable by the library):
 *   - if input != NULL and 0 < len <= 12582912 (12 MiB), input points to
 *     len readable bytes for the duration of the call;
 *   - out_len is NULL or points to a writable size_t.
 *
 * Returns NULL only when out_len is NULL. Otherwise *out_len is set and the
 * returned buffer (never empty) must be released with kachd_secure_free
 * using the same pointer and *out_len. Never free it with any other
 * allocator. A NULL input, len == 0 or len > 12 MiB yields an
 * "invalid_input" response without reading input.
 *
 * Requests may contain the storage key and plaintext, and responses may
 * contain plaintext: zeroize the input buffer before freeing it.
 */
uint8_t *kachd_secure_call(const uint8_t *input, size_t len, size_t *out_len);

/*
 * Zeroizes and frees a buffer returned by kachd_secure_call. NULL is a
 * no-op. Each buffer must be freed exactly once and not used afterwards.
 */
void kachd_secure_free(uint8_t *output, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KACHD_SECURE_H */
