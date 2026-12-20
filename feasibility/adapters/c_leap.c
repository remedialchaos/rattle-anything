#include <stddef.h>
#include <stdint.h>

/*
 * Canonical decimal Gregorian leap-year predicate without signed overflow UB.
 * Returns 0 on valid input (setting *out to 0 or 1), or -1 on malformed input.
 */
int c_is_leap(const char *s, size_t len, int *out) {
    if (s == NULL || out == NULL || len == 0) {
        return -1;
    }
    size_t i = 0;
    int negative = 0;
    if (s[0] == '-') {
        negative = 1;
        i = 1;
    }
    size_t digits = len - i;
    if (digits == 0 || digits > 128) {
        return -1;
    }
    if (s[i] == '0' && (negative || digits > 1)) {
        return -1;
    }
    uint64_t rem = 0;
    for (; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') {
            return -1;
        }
        rem = (rem * 10u + (uint64_t)(c - '0')) % 400u;
    }
    *out = (rem % 400u == 0u) || ((rem % 100u != 0u) && (rem % 4u == 0u));
    return 0;
}
