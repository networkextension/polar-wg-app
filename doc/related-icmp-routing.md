# Native gateway route diagnostics

The macOS native `wg_core` can opt a peer into receiving IPv4 ICMP destination-unreachable and time-exceeded errors with `AllowRelatedICMP = true`. This is disabled by default. Normal packets continue to require the authenticated peer to own their inner source address.

For this narrow exception, the quoted original destination must belong to the authenticated peer's AllowedIPs, and the quoted source must equal the ICMP recipient. Outer and quoted header lengths are bounded, and fragmented packets are rejected. This is route association, not connection tracking: the peer is trusted to generate diagnostic errors associated with its routed destinations. Enable it only for trusted gateway peers. IPv6 related errors are not supported.

The agent renders the option from `allow_related_icmp` and caches additive server `route_settings` metadata. `wg-postup.sh` applies MTU only to accepted IPv4 routes, with range 576–9000. An older server clears the optional metadata. A metadata-only update also restarts the native tunnel so the changed MTU takes effect. Deploy this core before enabling the corresponding server policy.

## Verification

```sh
cc -std=c11 -Wall -Wextra -fsanitize=address,undefined -Isrc \
  tests/test_related_icmp.c src/allowedips.c -o /tmp/test-related-icmp
/tmp/test-related-icmp
bash -n scripts/wgctl-agent.sh scripts/wg-postup.sh
```

Native macOS compilation and sanitizer tests pass. Earlier macOS gateway/client trials reached the final destination with UDP and ICMP traceroute. Complete PMTUD behavior and performance under load remain separate acceptance work. No Apple simulator is used.
