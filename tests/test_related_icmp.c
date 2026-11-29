#include <assert.h>
#include <stdio.h>
#include "../src/icmp_related.h"

int main(void) {
    int peer = 1, other = 2;
    struct aips_trie routes;
    aips_init(&routes, 32);
    assert(aips_insert_v4(&routes, 0x08080808, 32, &peer) == 0);
    uint8_t p[80] = {0};
    p[0] = 0x45; p[3] = 56; p[9] = 1;
    p[16] = 10; p[17] = 88; p[19] = 24;
    p[20] = 11;
    p[28] = 0x45; p[31] = 60; p[37] = 17;
    memcpy(p + 40, p + 16, 4);
    memset(p + 44, 8, 4);
    assert(wg_related_icmp4(&routes, &peer, p, 56));
    for (size_t n = 0; n < 56; n++) assert(!wg_related_icmp4(&routes, &peer, p, n));
    assert(!wg_related_icmp4(&routes, &other, p, 56));
    p[20] = 3; p[21] = 4;
    assert(wg_related_icmp4(&routes, &peer, p, 56));
    p[20] = 5; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[20] = 0; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[20] = 11; p[21] = 2; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[21] = 0; p[40] = 11; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[40] = 10; p[44] = 9; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[44] = 8; p[6] = 0x20; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[6] = 0x40; assert(wg_related_icmp4(&routes, &peer, p, 56));
    p[6] = 0; p[34] = 0x20; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[34] = 0; p[28] = 0x44; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[28] = 0x4f; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    p[28] = 0x45; p[0] = 0x44; assert(!wg_related_icmp4(&routes, &peer, p, 56));
    aips_destroy(&routes);
    puts("related ICMP ownership and malformed-packet checks passed");
    return 0;
}
