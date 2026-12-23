# Hardened opt-in hybrid Auto Unlock ranging — details

This document describes the hardened `-itlawdlfakeranging` path and its
security limits. It is still an experimental, opt-in workaround, not a
replacement for native secure Time-of-Flight ranging.

## Summary

- `-itlawdlfakeranging` is opt-in and off by default.
- It performs the protected category-9 Watch request/follow-up exchange and
  authenticates the Watch responses with CCMP-128 using the first 16 bytes of
  the AUTH key material.
- Completion is gated on authenticated Watch responses and their hardware RX
  RSSI (default `-68 dBm`, configurable with `itlrange_min_rssi`; `-120`
  deliberately disables the gate and is unsafe).
- RTT and distance remain synthetic zero. This is not equivalent to native
  secure ToF ranging.
- On failure it stays fail-closed: no valid event-85 result is posted when the
  authenticated exchange or the gate fails, and there is no automatic
  distance-0 fallback.
- On one Intel test machine the hardened path completed the protected exchange
  end-to-end and unlocked with `errorCode: 0` and `withinRange: true`.

## Protected exchange

The path follows the observed protected exchange:

- AUTH/ENABLE/START handling and the result-record shape match the native
  control and userspace contracts.
- The CCMP-128 key is the first 16 bytes of the AUTH key blob.
- Requests are protected category-9 action frames; the first request carries
  the required extra information element and follow-ups use the compact
  variant.
- The Watch answers with four bursts of three protected responses:
  - MAC frame sizes `232 / 213 / 165` bytes,
  - plaintext bodies `188 / 169 / 121` bytes.
- Each response pair/burst is checked for peer, BSSID, channel, action/category,
  exact response length, CCMP MIC, strictly increasing CCMP PN, and the Watch
  dialog/follow-up progression.
- Four authenticated bursts (12 response frames) are required before a result
  can complete.

A channel-6 capture of a successful hardened exchange confirmed:

- 4 outgoing requests and 12 Watch responses in four complete bursts.
- Watch response CCMP PNs progressed in the expected sequence across the bursts.
- Request to first response took about 7.2–7.4 ms.
- Spacing inside each burst was about 7.2–9.0 ms.
- The complete protected exchange took about 115 ms.
- All observed timings fit the enforcement bounds below.

## Implemented hardening

### Frame and exchange validation

- Constant-time CCMP MIC verification.
- Strict peer, BSSID, channel, frame-type, category/action and response-length
  checks.
- Strictly increasing CCMP PN per session; duplicates and out-of-order frames
  are rejected.
- Watch dialog/follow-up progression validation within and across bursts.
- Request/round state gating: a response is only accepted while a matching
  request round is outstanding.
- Every accepted response must be on the expected channel and have valid RX
  RSSI metadata.
- Four complete authenticated bursts are required; missing/extra/malformed
  frames fail closed.

### Host timing bounds

- Request-to-first-response bound: 150 ms.
- Intra-burst frame-gap bound: 100 ms.
- These bounds are calibrated generously against normal exchange behavior and
  are defense-in-depth against slow or queued relays only. They do not stop a
  local or low-latency relay.

### Key handling

- Firmware key-slot cleanup on success, cancel, timeout, replacement, stop and
  detach.
- Volatile wiping of key material, key-install commands, command handoff
  structures and CCMP/AES temporary buffers.
- SHA-256 fingerprints of the 32-byte AUTH key prefix are retained in a
  per-boot history; reusing any key seen in the current boot fails closed.
- Raw previous keys are not retained; fingerprints are never logged or
  published.
- TX CCMP PN starts from a cryptographic random value with headroom for the
  exchange and overflow/zero guards.
- Key material is never logged or published in diagnostics.

### Result gating

- RSSI is taken only from authenticated protected Watch responses.
- Each burst uses the median of its three authenticated responses; completion
  uses the minimum of the four burst medians.
- Threshold is `-68 dBm` by default and clamped to `[-120, -20]`.
- Lowering the threshold weakens the gate; `-120` disables it explicitly and
  must be treated as unsafe.
- No synthetic distance-0 fallback exists when the exchange or gate fails.

## Difference from native secure ranging

| Aspect | Native secure ranging | This hybrid path |
|---|---|---|
| Protected exchange | Protected Apple ranging exchange | Same protected request/response exchange and CCMP key material |
| Distance measurement | Trusted fine RX timing / ToF measurement | No trusted fine RX timing for protected category-9 responses; timing remains synthetic |
| RTT/distance fields | Real measured values | `RTT=0`, `distance=0` |
| Completion decision | Physical range/time measurement and result validation | Authenticated exchange plus RSSI gate |
| Watch-reported timing fields | Part of measurement data | Untrusted/ignored; timing metadata is coarse, noisy or relative |
| Replay/freshness | Apple-controlled protocol/result checks | Session key, CCMP PN, dialog/follow-up, state and host timing bounds; no host-issued challenge exists |

The main gap is the measurement chain: on this Intel hardware there is no
trusted fine RX timestamp for protected category-9 Watch responses.

### Why the supported time-sync paths do not close the gap

- The firmware's fine RX timestamp path only classifies specific supported
  frame shapes (public-action FTM Response and WNM Timing Measurement
  Response). Protected Watch category-9 responses do not match.
- The received frame cannot be rewritten on the host before firmware
  classification, and the Watch protocol does not let the host choose the
  Watch's response category/action or CCMP header bytes.
- The supported TX-confirm path can be triggered for a transmitted request,
  but it timestamps the request and ACK arrival, not the protected Watch
  response. ACK arrival is also unauthenticated and spoofable.
- Therefore the hardware time-sync path cannot supply a trustworthy
  request-to-response RTT for this exchange.

## Security issues and limits

### 1. Relay and amplification remain the primary limitation

- An active relay can forward the protected frames between a distant Watch
  and the Mac without knowing the key. Authentication still succeeds, and the
  relayed response can arrive with strong RSSI near the Mac.
- RF amplification, directional antennas or a high-gain link can make a distant
  Watch look close.
- The host latency bounds only reject slow or queued relays; a local or
  low-latency relay passes.
- This cannot be fixed with RSSI or software timing while the protocol and
  hardware lack a trusted physical time measurement.

### 2. RSSI is a heuristic, not a distance bound

- RSSI varies with body, orientation, multipath, room layout and radio
  calibration.
- A threshold trade-offs false accept and false reject behavior.
- Signal consistency checks can catch malformed or inconsistent frames, but an
  amplifier or relay can present stable high RSSI.

### 3. Replay and freshness

- Within a boot, repeated key material fails closed via the key-fingerprint
  history, including non-adjacent reuse.
- The key-reuse history is in RAM and resets on reboot. If the Watch reuses a
  stored key across reboots and no fresh challenge exists, an old complete
  protected exchange could be replayed. Persistent fingerprint storage could
  reduce this, but it is best-effort because local root/storage rollback cannot
  be fully defended without attestation.
- The Watch response authentication blob is keyed from Watch-local timing with
  fixed counters and no host-issued nonce. Host-visible absolute Watch timing
  is only exposed in unauthenticated timing fields, which can be spoofed or
  replayed. It therefore authenticates frame origin/integrity, not freshness.
- Within a session, CCMP PN monotonicity, dialog/follow-up checks, exact frame
  structure, state gating and timing bounds reject duplicate, reordered,
  spliced or stale frames.

### 4. Key compromise

- If the 32-byte AUTH key material is compromised, an attacker can forge
  protected frames and spoof responses from near the Mac.
- Key compromise is outside the protection of this protocol.

### 5. Departure from real distance gating

- Because `RTT=0` is used in the posted result, userspace perceives distance 0
  once a valid record is accepted.
- The only security decision in this path is whether the driver accepts the
  authenticated exchange and passes its RSSI gate.

### 6. Configuration and user control

- The feature is opt-in and default off.
- Lowering `itlrange_min_rssi` weakens the gate; `-120` disables it.
- Boot arguments are controlled by the local machine owner/root, so this is a
  safety and explicit-user-choice boundary, not a boundary against a hostile
  administrator.

## What is feasible without changing the protocol

- Continue using the protected exchange, CCMP MIC and authenticated Watch
  responses.
- Keep improving result-field fidelity from genuinely available hardware RX
  metadata (RSSI/channel, and SNR/PHY error only where a trusted hardware
  source exists).
- Tighten exchange timing/retry/dialog handling and latency checks.
- Add persistent, privacy-preserving key-reuse fingerprints as best-effort
  cross-boot replay mitigation.
- Investigate hardware-assisted CCMP TX/RX for key hygiene and closer behavior
  to the native protected-frame path; this does not provide fine timing.
- Keep the feature opt-in and clearly labeled insecure.

## What requires hardware, firmware or protocol changes

- **Trusted fine RX timestamp for protected category-9 frames:** required for
  real ToF/RTT and real distance gating. The stock driver/firmware path does
  not expose it; the remaining route is firmware/hardware support or a
  different Wi-Fi chipset. Modifying the Intel firmware timestamp path is
  blocked by the firmware verification/trust boundary in the current setup.
- **Host-issued freshness challenge or authenticated absolute Watch timing:**
  would address replay/freshness without relying on RSSI; this is a protocol
  change and cannot be added by the driver alone.
- **True relay/amplification resistance:** requires a physical-layer time or
  range measurement authenticated to the exchange; RSSI cannot provide it.

## Patch layout and verification

The hardened change is provided as seven per-file patches for the current
upstream base (`v0.8.0-alpha.1`):

1. `01-auto-unlock-ranging-header.patch`
2. `02-airportitlwm-ranging.patch`
3. `03-airportitlwm-accessor.patch`
4. `04-airportitlwm-skywalk-interface.patch`
5. `05-airportawdl-coex-protection.patch`
6. `06-autounlock-ranging-hooks.patch`
7. `07-iwx-ranging-exchange.patch`

The patch series applies cleanly in order to a clean tree. A clean build from
the applied patches produced the same kext binary as the tested build, and the
hardened build completed the Watch unlock described above.

## Non-claims

- This is not native secure ToF ranging.
- RSSI is not a distance bound.
- A local relay or amplifier can still defeat it.
- The feature is experimental, opt-in, default off, and should not be presented
  as equivalent to Apple's secure ranging.
