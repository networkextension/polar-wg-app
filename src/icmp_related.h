#ifndef POLAR_ICMP_RELATED_H
#define POLAR_ICMP_RELATED_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "allowedips.h"

/* Optional gateway diagnostic support. The authenticated peer must own the
 * quoted destination, and the quoted source must equal the error recipient.
 * Only complete unfragmented IPv4 ICMP errors are eligible; ordinary traffic
 * continues through the normal receive-source AllowedIPs check. */
static inline int
wg_related_icmp4(const struct aips_trie *routes, const void *peer,
                 const uint8_t *p, size_t len)
{
    if (!peer || len < 20 || p[0] >> 4 != 4 || p[9] != 1) return 0;
    size_t ihl = (p[0] & 15) * 4u;
    size_t total = ((size_t)p[2] << 8) | p[3];
    if (ihl < 20 || total > len || total < ihl + 8 + 20 + 8) return 0;
    if ((p[6] & 0x3f) || p[7]) return 0;
    const uint8_t *icmp = p + ihl;
    if (!((icmp[0] == 11 && icmp[1] <= 1) ||
          (icmp[0] == 3 && icmp[1] <= 15))) return 0;
    const uint8_t *q = icmp + 8;
    if (q[0] >> 4 != 4) return 0;
    size_t qihl = (q[0] & 15) * 4u;
    if (qihl < 20 || ihl + 8 + qihl + 8 > total) return 0;
    if ((q[6] & 0x3f) || q[7]) return 0;
    if ((((size_t)q[2] << 8) | q[3]) < qihl + 8) return 0;
    if (memcmp(p + 16, q + 12, 4) != 0) return 0;
    return aips_lookup(routes, q + 16) == peer;
}
#endif
