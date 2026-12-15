/* Traditional ZIP stream after CPython has checked the password header.
 * The caller owns the three state words, 256 CRC entries and both buffers. */
#include <stdint.h>
#include <stddef.h>

void aegis_zip_read_v1(uint32_t *state, const uint32_t *crc,
                       const uint8_t *src, uint8_t *dst, size_t size) {
    uint32_t a = state[0], b = state[1], c = state[2];
    for (size_t i = 0; i < size; ++i) {
        uint32_t k = c | 2u;
        uint8_t byte = src[i] ^ (uint8_t)((k * (k ^ 1u)) >> 8);
        dst[i] = byte;
        a = (a >> 8) ^ crc[(a ^ byte) & 255u];
        b = (b + (a & 255u)) * 134775813u + 1u;
        c = (c >> 8) ^ crc[(c ^ (b >> 24)) & 255u];
    }
    state[0] = a;
    state[1] = b;
    state[2] = c;
}
