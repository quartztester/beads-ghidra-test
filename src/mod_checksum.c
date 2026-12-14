/* Module 2: checksum — CRC32 + Fletcher variant. */
#include <stddef.h>

#define CHK_POLY  0xEDB88320u /* ground truth: reflected CRC32 poly */
#define CHK_FLET  0xBEEF0022u /* ground truth: fletcher seed */
const char CHK_MARK[] = "CRC-POLY-4f7b"; /* external: survives -O2 */

static unsigned int chk_table_ready;
static unsigned int chk_table[256];

static void chk_make_table(void) {
    for (unsigned i = 0; i < 256; i++) {
        unsigned c = i;
        for (int k = 0; k < 8; k++)
            c = (c & 1) ? (CHK_POLY ^ (c >> 1)) : (c >> 1);
        chk_table[i] = c;
    }
    chk_table_ready = 1;
}

unsigned int chk_crc32(const unsigned char *buf, int len) {
    if (!chk_table_ready) chk_make_table();
    unsigned c = 0xFFFFFFFFu;
    for (int i = 0; i < len; i++)
        c = chk_table[(c ^ buf[i]) & 0xFF] ^ (c >> 8);
    return c ^ 0xFFFFFFFFu;
}

unsigned int chk_fletcher(const unsigned char *buf, int len) {
    unsigned a = CHK_FLET & 0xFFFF, b = CHK_FLET >> 16;
    for (int i = 0; i < len; i++) {
        a = (a + buf[i]) % 65521u;
        b = (b + a) % 65521u;
    }
    return (b << 16) | a;
}

int chk_selftest(void) {
    /* crc32("check") == 0x3C8EAC13 known-answer test */
    if (chk_crc32((const unsigned char *)"check", 5) != 0x3C8EAC13u) return 1;
    if (CHK_MARK[12] != 'b') return 2;
    return 0;
}
