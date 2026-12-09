/*
 * kachd_ffi: C-ABI bridge over kachd-client (HTTP + WebSocket + SQLite + OpenMLS).
 * ABI version 1.
 */
#ifndef KACHD_FFI_H
#define KACHD_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Executes one UTF-8 JSON FfiCommand and returns an owned UTF-8 JSON response.
 * Input must be at most 16 MiB. A null input, empty or oversized request
 * returns an error envelope. A null out_len returns NULL without reading input.
 * Otherwise out_len must point to a writable size_t disjoint from input.
 * The response is length-delimited and has no terminating NUL.
 * Release every non-NULL return value with kachd_ffi_free(ptr, *out_len).
 * The caller retains ownership of input and should wipe sensitive requests.
 */
uint8_t *kachd_ffi_call(const uint8_t *input, size_t len, size_t *out_len);

/*
 * Zeroizes and frees a buffer returned by kachd_ffi_call. A null output
 * is a no-op. Pass each live pointer and its exact length once.
 */
void kachd_ffi_free(uint8_t *output, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* KACHD_FFI_H */
