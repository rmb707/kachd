// One process per device: the app's C ABI keeps one global engine per process.
#include "kachd_ffi.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(void) {
    char *request = NULL;
    size_t capacity = 0;
    ssize_t length;
    while ((length = getline(&request, &capacity, stdin)) > 0) {
        size_t size = 0;
        uint8_t *reply = kachd_ffi_call((const uint8_t *)request, (size_t)length, &size);
        memset_s(request, capacity, 0, (size_t)length);
        if (!reply) return 1;
        size_t written = fwrite(reply, 1, size, stdout);
        kachd_ffi_free(reply, size);
        if (written != size || putchar('\n') == EOF || fflush(stdout)) return 1;
    }
    free(request);
    return ferror(stdin) ? 1 : 0;
}
