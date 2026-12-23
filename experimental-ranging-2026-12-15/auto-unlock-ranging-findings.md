# Apple Watch Auto Unlock over Intel Wi-Fi — findings and experimental ranging status

**Status date:** 2026-12-15  
**Scope:** Intel Wi-Fi / ForbiddenItlwm, Apple Watch lock-screen Auto Unlock (issue #85).  
**Companion artifact:** experimental code patch against current upstream (`0.7.0-beta.4`).

> **Security and status summary**
>
> - The opt-in `-itlawdlfakeranging` path is **experimental and insecure**. It
>   completes the macOS Auto Unlock flow with a synthetic result at distance 0,
>   so it bypasses the physical-proximity check. It is off by default and must
>   never be presented as real proximity verification.
> - **Bidirectional protected communication between the Watch and the
>   Hackintosh succeeded.** The driver crafts and sends Watch-compatible
>   protected FTM-style requests, the Watch answers each round with its
>   protected three-frame burst, and the driver decrypts and parses all
>   responses: 12/12 in the first four-round exchange, 30/30 in the 10-round
>   exchange, and 55/55 in the final multi-round run (18 complete bursts plus
>   the first frame of burst 19), with 20/20 hardware TX confirms. The
>   remaining missing piece is a trusted, authenticated, fine-grained RX
>   timing path to turn that exchange into a secure distance measurement.
> - The Intel firmware has usable hardware time-sync confirmations for some
>   frame classes. A protected category-9 TX frame can be made to pass the
>   classifier by choosing its software-CCMP wire header/Packet-Number bytes so
>   the classifier sees a recognized category-4 FTM Response shape while the
>   Watch still decrypts the frame normally. This yields real 10 ns TX
>   departure/ACK timestamps, but only an ACK-arrival RX timestamp; that is not
>   a secure distance measurement.
> - Extending the LMAC firmware's RX timestamp/matching path is blocked by the
>   chip's own firmware image verifier. Modified LMAC sections are rejected
>   before LMAC starts, independently of the host's BIOS Secure Boot state.
>   Bypassing that verifier is unresolved.

Evidence in this document is a mix of **hardware-verified** results and
**static/protocol analysis**. Where a previous conclusion was retracted, the
correction is noted in the "Do not re-investigate" section.

---

## 1. What Auto Unlock needs from Wi-Fi

Auto Unlock has three independent legs:

1. **BLE / pairing.** The Mac and Watch establish the authenticated session and
   exchange the AWDL/ranging material. On Intel Hackintosh systems this leg
   works with the existing Bluetooth patches and the appropriate opt-in boot
   flags.
2. **AWDL peer discovery.** The Watch announces over AWDL on the channel it is
   currently using (in the tested 2.4 GHz setup: channel 6). The Mac's AWDL
   listener must hear those frames. A peer only becomes eligible for ranging
   after the Watch advertises its over-air rangeable capability; this is a
   property of the received Data Path State information, not a value the driver
   can set through a ranging ioctl.
3. **Ranging.** macOS sends ranging enable/start/authenticate operations to the
   driver. The driver must report a ranging result with `errorCode == 0` and a
   positive in-range verdict (`shouldUnlock`). The numeric distance is recorded
   but is not itself the unlock gate.

The system completes the flow only when the ranging result reaches userspace
and the in-range recommendation is produced. Errors such as "ranging timeout"
or an unsupported driver call abort the attempt.

### What was established about the control plane

- The tested macOS build does not rely on the ranging capability query in the
  working flow; it sends the enable/start/authenticate operations directly.
- A successful start requires an availability-window start to have been
  delivered for the AWDL interface. In the tested flow the stock driver did not
  supply one before the kernel start gate timed out; the experimental path
  supplies a minimal one when ranging is enabled.
- The authentication request observed on the tested hardware carries **role 3**
  (not 4) and a **64-byte padded ranging key**. Other testers/Watch models
  have shown different role values in kernel logs, so role handling must be
  verified across platforms before generalizing. Key material must remain
  private: it is never logged or published, only its length and the last two
  bytes of the peer identifier are exposed in diagnostics.
- Native request validation is strict:
  - a missing request or an authenticate request with no key is invalid;
  - START is accepted only while ranging is inactive;
  - STOP is accepted only while ranging is active;
  - a toggle violation returns a bad-argument error;
  - START also requires its nonzero "required" field.
- Posting the synthetic authentication-done and measurement notifications
  **inside** the authenticate handler re-enters the kernel start path and
  produces a duplicate START that strict validation rejects. Deferring the two
  notifications on a work-loop timer reproduces native asynchronous timing and
  makes the clean opt-in flow succeed.

### Result contract (driver → macOS → unlock)

The validated output path is:

1. The driver handles ranging enable/start/authenticate and, after
   authentication, emits:
   - an authentication-done notification (type, zero status/reason, peer
     identifier, zero tail); and
   - a 448-byte measurement-result record.
2. The measurement record must contain:
   - the **same peer identifier** as the pending START request; otherwise the
     kernel discards the result;
   - an initiator flag and the requirement bit that makes the userspace parser
     accept the record;
   - a nonzero valid-count/status gate and a sample count of at least one;
   - between zero and eight sample records, each carrying RTT/status/RSSI and
     related metadata;
   - a float distance value (recorded, but not used as the unlock threshold;
     the recommendation uses RTT).
3. The kernel matches the record to the pending request, stamps sample
   timestamps/channel information, and notifies userspace to fetch the result.
4. `airportd` keeps only samples whose RTT status is zero and whose PHY error
   mask is clear, and rewrites the valid count.
5. `nearbyd` computes a distance from the RTT using a fixed scale
   (`RANGING_RTT × 0.0149896229`) and a Gaussian/lognormal likelihood model; a
   zero RTT gives distance 0 and a positive `shouldUnlock` recommendation for
   one or more valid samples.
6. `sharingd` requires `errorCode == 0` and `results[0].shouldUnlock == true`.
   The `distanceMeters` value is not the gate. The
   `phoneAutoUnlockSkipRanging` defaults key was not consulted in the tested
   build and was not used for the successful result.

Observed latency: the synthetic result is stored quickly but userspace
delivery waits for the kernel's roughly 5-second ranging-session timeout
(`totalUnlockTime` about 5.7–6.0 s, `awdlRangingTime` about 5.0 s). A native
reference completed in about 300 ms. Reducing this latency is a remaining
polish item once real measurement events drive the session.

---

## 2. BLE, AWDL, and listener findings

- The BLE leg needs the project's existing Bluetooth fixes and opt-in flags;
  the ranging work does not replace them.
- The Watch's AWDL channel is live interface state, not a permanent hard-coded
  channel. In the tested setup it was on 2.4 GHz channel 6. If the Mac's
  listener is parked on a different channel, the Watch's frames are not
  parsed, the peer never becomes rangeable, and ranging aborts before the
  driver sees START.
- Forcing the listener to channel 6 (or having macOS's 2.4 GHz-dominant plan
  pick it) lets the Watch's Data Path advertisements through, promotes the
  peer to rangeable, and reaches the driver ranging calls.
- The native Broadcom stack uses a ranging-gated peer-channel-sequence
  adoption path; the Intel driver has no equivalent peer-adoption path. The
  tested workarounds change the single listener pick rather than implementing
  full peer-sequence adoption.
- The rangeable capability is per session: it appeared only after the attempt
  progressed into ranging, and was absent in some older probe runs whose flow
  diverged earlier. Therefore an absent rangeable bit can reflect a broken
  earlier phase, not merely an RF/channel problem.

---

## 3. Experimental synthetic ranging path

The companion patch contains the opt-in synthetic path used to validate the
whole macOS contract.

### Behavior

- Enabled only by the `-itlawdlfakeranging` boot argument on verified builds;
  inactive on unverified/non-target systems and off by default.
- Advertises the Auto Unlock capability bits (capability byte-7 mask and the
  AWDL interface bit) and handles the ranging enable/start/authenticate calls
  with native-style validation.
- On a nonzero enable it posts one minimal AWDL availability-window start per
  enable session; the state is cleared on disable and teardown, not on STOP.
- On authentication role 3 it schedules, after the authenticate handler
  returns:
  1. a synthetic authentication-done notification (30 ms timer); then
  2. a synthetic measurement result 20 ms later.
- The measurement record carries the request peer, the initiator/required
  flag bits, one zeroed sample, distance 0.0, valid count 1, and sample count
  1.
- A matching `setP2P_COEX_PROTECTION` acknowledgement is provided while the
  path is enabled; otherwise the stock unsupported return is preserved.

### Verified hardware result

The clean opt-in path (strict validation, no older diagnostic A/B knobs)
unlocked the Mac on multiple hardware runs, including the upstream-rebased
port; earlier probe builds with A/B flags also completed the flow:

- `errorCode: 0`, `withinRange: true`, `distance: 0`, `success: 1`;
- the kernel, `airportd`, `nearbyd`, and `sharingd` all accepted the record;
- the Mac visibly unlocked.

### Verification of the companion patch on a clean base

The companion patch itself was applied to a clean upstream `0.7.0-beta.4`
checkout, built for the verified target, deployed, and tested on the same
hardware with the probe boot flags active:

- the synthetic path completed Auto Unlock end to end (`success: 1`,
  `errorCode: 0`, `withinRange: true`, `distance: 0`, `totalUnlockTime` about
  5.8 s, `awdlRangingTime` about 5.1 s) and `authRole=3`, `authKeyLen=64` was
  observed;
- the protected exchange repeated on this clean-base build: **54/54** Watch
  responses decrypted and parsed across 18 complete three-frame bursts, with
  **19** protected TX hardware time-sync confirms and still **zero** RX
  measurement notifications (`notif=0`); the TOF engine still reported no
  response;
- a new channel-6 capture showed the same native-shaped air flow: protected
  Mac initial/compact request frames and Watch 188/169/121-byte response
  bodies in 18 complete bursts.

This confirms the published patch is self-contained and reproduces both the
opt-in synthetic Auto Unlock success and the complete protected Watch FTM
exchange on a clean upstream base.

### Limits and warnings

- **Not secure proximity verification.** The result is synthetic and always
  indicates in-range; no physical distance is measured and no anti-relay or
  proximity-security property exists.
- The capability advertisement may enable other Continuity paths; turn the
  flag off after testing.
- Result delivery waits for the kernel's ~5 s session timeout instead of the
  native ~300 ms path.
- Only the verified target build enables the path; behavior on other targets
  is intentionally inactive.
- The authenticate key is never copied out or logged by the synthetic path;
  only its length is published. Peer diagnostics show only the last two bytes.

---

## 4. Real Watch ranging investigation

### 4.1 What the Watch speaks

Native captures show that Auto Unlock ranging is **standard 802.11mc FTM
framing carried in protected category-9 Action frames, extended with
Apple-proprietary vendor information elements and session-key protection**. It
is not plaintext public-action FTM:

- Every unicast measurement frame in native success captures is a protected
  Action frame encrypted with the session/ranging key. No unprotected
  public-action FTM frames exist in those captures; all other action frames are
  unprotected AWDL broadcasts.
- In the native four-measurement exchange, the Mac sends an initial compact
  request and the Watch answers in **four bursts of three protected response
  frames**; the Mac sends compact follow-up requests after the first three
  bursts. Intra-burst spacing is about 7–8 ms; the whole exchange takes about
  100 ms on air.
- Watch response bodies have fixed shapes of 188, 169, and 121 bytes for the
  first, second, and third frames of a burst (matching the standard FTM
  responder fields plus the Apple IE extensions).
- The Watch's action dispatcher/TOF parser examines category-9 protected dual
  public action frames and category-4 public action frames, but its parser
  requires the expected action code, dialog/peer fields, its custom channel/
  bandwidth IE, and the Apple vendor-specific IE with nested timing TLVs. Live
  probes showed:
  - plain standard public-action FTM with an Intel vendor IE was ACKed by the
    Watch radio but ignored by its ranging responder;
  - crafted Watch-layout category-9 frames were answered by the Watch responder
    when the session was armed and the addressing matched native framing;
  - crafted Watch-layout category-4 sentinels were ACKed but did not produce a
    ranging response in that test.
- Static analysis shows the Watch's TOF responder is armed by its own local
  Apple80211 ranging flow (Watch-local enable/start/authenticate), not by
  over-air Mac frames directly. In the synthetic Auto Unlock session the
  Watch's responder is armed and does answer host-crafted protected
  category-9 FTM-style frames.
- The Watch and Mac pad the session ranging key with ASCII `'0'` to 64 bytes.
  The first 16 bytes of the 32-byte TOF key are installed as the CCMP-128 link
  key material; the full 32-byte portion feeds the Watch's HMAC-SHA256
  generation of its Ri/Rr blob. macOS derives the ranging key from AKS/BLE
  session material and passes the 64-byte blob verbatim to the driver in the
  authenticate request; the exact KDF is outside the driver and remains
  unrecovered.
- The Watch's exported timing metadata is not a simple secure RTT timestamp:
  - the fixed-body TOA field in the third response comes from a PHY
    notification value computed from correlation/CFR delay state, with raw
    units consistent with roughly 1.5625 ps (still partly inferred rather than
    proven) and observed values that are noisy and non-monotonic;
  - the vendor timing block in the third response carries microsecond-scale
    HAL/TSF deltas and copied global-buffer bytes (observed zero), and the
    Watch's own host diagnostic conversion divides the raw delta by 640000;
  - neither field gives an absolute, authenticated round-trip timestamp usable
    as secure RTT by itself.

### 4.2 What was achieved with the driver probe

A diagnostic probe gated by boot arguments was used to craft and inspect the
exchange. **The Watch and Hackintosh exchanged complete multi-round protected
FTM traffic in both directions:**

- The probe installs the first 16 bytes of the authenticate key as a CCMP-128
  key for the AWDL listener station in private driver memory (never logged).
- It constructs Watch-shaped protected action frames. Native BSSID/duration
  framing was essential: earlier probes using the peer address as BSSID were
  ACKed at the MAC but dropped before the Watch TOF parser; using the native
  AWDL wildcard BSSID and duration made the Watch answer reliably.
- The driver bypasses the normal hardware-decrypt drop for these probe frames
  and performs software CCMP-128 decryption/MIC verification on the stack.
- Verified exchange results:
  - **Watch responses in every round**: 12/12 responses in the first full
    four-round exchange, 30/30 in the 10-round exchange, and 55/55 in the
    final run (18 complete bursts plus the first frame of burst 19); the Mac
    sent an initial request and up to 18 compact follow-up requests, and the
    Watch answered each round;
  - all responses decrypted with valid CCMP MIC and parsed as category-9
    FTM responses (action 33; body lengths 188, 169, and 121 bytes for
    first/second/third response frames, identical to native success capture
    frame sizes);
  - all 20 protected TX frames in the final run (initial request, 18
    follow-ups, and one category-4 diagnostic) produced hardware time-sync
    confirms, confirming the protected-frame TX path worked end to end;
  - malformed/unmatched responses do not crash the driver;
  - the Watch's dialog/sequence fields and vendor timing block were mapped.

### 4.3 Intel firmware findings

Intel firmware has two relevant built-in mechanisms:

1. **Offloaded TOF engine.** The firmware carries TOF support and accepts its
   standard TOF configure/range-request commands. A live probe caused the
   firmware to transmit a standard public-action FTM Request with an Intel
   vendor IE on channel 6. The Watch acknowledged it at the radio level but
   never answered the ranging request (firmware reported no response). The
   documented TOF API has no arbitrary vendor-IE/template field, and static
   analysis of the firmware command handlers shows the location commands read
   only the documented request structures — there is no hidden vendor-IE
   injection path. Interoperability with the Watch through the standard engine
   was not achieved.

2. **Time-sync timing notifications.** The firmware accepts the time-sync
   configuration path and emits real hardware 10 ns TX timing confirmations
   even though the capability tables do not advertise the timestamp
   notifications. Confirmed accepted frame classes are:
   - public-action FTM Response (category 4, action 33), including when the
     frame is hardware-encrypted protected; and
   - unprotected WNM Timing Measurement Response (category 11, action 1).

   It does **not** recognize FTM Request (category 4, action 32) or
   unprotected/protected category-9 TOF-shaped frames by their plaintext
   payload. The TX classifier inspects the first payload bytes it is given:
   for hardware-encrypted frames that is the plaintext, so a protected
   category-4 response is recognized, while a protected category-9 frame is
   not. For software-encrypted probe frames (hardware encryption disabled), the
   CCMP header sits at the start of the transmitted payload; choosing Packet
   Number/header bytes that look like a recognized category-4 FTM Response
   makes the firmware emit a hardware confirm for the protected category-9 TX
   frame while the Watch still decrypts it normally and answers. This worked
   for every protected TX frame in the runs (11/11, then 20/20).

   The TX confirm contains verified 10 ns hardware timestamps:
   - TX `t1` matches the successful (last-retry) air departure;
   - RX `t4` is the ACK arrival;
   - `t4 − t1` tracks frame airtime + SIFS + ACK across all frame sizes and
     matches pcap timing after a constant clock offset; this confirms the
     timestamps are real hardware values, not software estimates.

   Even with the PN trick:
   - **no RX measurement notification** was emitted for the protected Watch
     responses (the time-sync RX measurement path exists internally in LMAC
     but the stock RX classifier does not match protected category-9 frames,
     and no host command was found that triggers the LMAC emitter for those
     frames);
   - the ACK-arrival timestamp is an unauthenticated ACK time and is spoofable
     by a relay;
   - RX descriptors only provide microsecond-scale timestamps.

   Therefore the confirmed timestamps are useful diagnostics, but not a secure
   RTT measurement.

### 4.4 Why the secure path is still blocked

To compute a secure RTT for the Watch exchange, the driver needs trusted
fine-grained timing for the authenticated Watch response as well as the TX
departure, bound to the session key/protocol so a relay cannot shorten the
measured distance. Current state:

- The host can craft and decrypt the full protected FTM exchange, and the
  Watch/responder path is verified in both directions.
- The firmware time-sync path gives a trusted 10 ns TX timestamp for the
  crafted protected request (via the wire-header classifier trick), but not a
  trusted RX timestamp for the protected Watch response.
- The stock LMAC RX matcher/notification path is not triggered by protected
  category-9 responses, and no host command was found that calls the LMAC
  measurement emitter for arbitrary protected frames.
- The Watch's returned timing fields include a noisy/non-monotonic PHY
  fine-TOA estimate and a microsecond-scale vendor timing block; neither
  provides a trusted absolute round-trip timestamp in the observed exchange.

The remaining candidate is a **firmware hook/patch** in the LMAC RX matching /
time-sync path so that protected category-9 Watch responses produce a fine RX
timestamp notification (or an equivalent authenticated measurement path). That
route is currently blocked by firmware image verification (see section 5).

---

## 5. Firmware image verification and the IML blocker

Intel firmware is loaded in stages. The host provides an intermediate loader
image and host-memory descriptors for the LMAC/UMAC images; the intermediate
loader running on the chip parses the signed firmware headers, copies the
sections into device memory, checks copy bounds, hashes the loaded content,
and verifies the signature using on-chip cryptographic hardware. The loader
code contains both RSA and elliptic-curve verification routines; the images
examined use the RSA path.

Hardware test finding:

- Two LMAC code patch sites were applied cleanly in the host-side firmware
  image before DMA, but the chip rejected the modified section during load.
  The failure was inside the on-chip firmware verifier, **not** host BIOS
  Secure Boot. LMAC never started.
- The intermediate loader's own image also carries a signed header. It is
  loaded and executed before the LMAC/UMAC verifier runs. Whether the boot ROM
  or hardware additionally authenticates that loader image itself has not been
  proven either way.
- The patch includes an opt-in, expected-byte-validated in-memory firmware
  section patch harness (`-itlawdlfwtest`) used for the failed experiment. It
  is disabled by default, is not a verification bypass, and is retained only
  for future controlled firmware-hook tests.

To enable a firmware hook, a future implementation would first need to answer
the loader-authentication question and find a legitimate or vulnerability-based
way past it. Candidate research directions, **none demonstrated**:

- determine whether the loader image itself is verified by ROM/hardware;
- if not, patch the loader's verification decision;
- if it is, look for loader weaknesses analogous to older Intel designs:
  host-provided DMA descriptor races/TOCTOU, cache flush/coherency behavior
  around the loader stack or code, section-copy bounds-check bypasses, or
  overwriting a loader return state before verification completes;
- any hook must preserve exact expected-byte checks, remain explicitly
  opt-in/experimental, and be tested for anti-relay/security properties before
  being described as secure.

---

## 6. Companion patch contents

The patch is a self-contained experimental diff against current upstream
(`0.7.0-beta.4`). It was built on a clean checkout, applied with
`git apply --check`/`git apply`, deployed, and hardware-tested (see section
3). It contains:

- `AutoUnlockRanging` interface and implementation:
  - opt-in `-itlawdlfakeranging` path with verified-build gating;
  - capability advertisement and ranging virtual hooks;
  - native-style enable/start/authenticate validation;
  - one availability-window start per enable session;
  - deferred authentication-done and measurement notifications on a work-loop
    timer, with state locks, owner/interface retention, and cleanup on
    stop/disable;
  - synthetic 448-byte measurement record with correct peer/flag/sample/valid
    contract and distance 0;
  - peer diagnostics limited to the last two bytes; key never exposed;
  - conditional `setP2P_COEX_PROTECTION` acknowledgement.
- Diagnostic Intel firmware probes in the HA:
  - `-itlawdltofprobe`: tests the documented TOF engine path and records the
    firmware response/status in a registry property;
  - `-itlawdltsprobe`: configures the time-sync path, sends diagnostic
    public/protected FTM/TM sentinels, installs the AUTH key prefix in private
    driver memory, software-CCMP encrypts/decrypts probe frames, and records
    timing rings/response fields in private diagnostics;
  - `-itlawdlfwtest`: expected-byte-checked experimental firmware section patch
    harness, default off;
  - RX/TX bypasses are active only for probe sentinel frames and only when the
    diagnostic boot flags are present.
- Build/collector/boot-flag documentation updates, including a read-only,
  identifier-redacting Auto Unlock collector script update.
- No raw captures, private logs, or internal reverse-engineering documents are
  included in the patch.

**Default behavior:** none of the new boot flags are set by default, so stock
behavior is unchanged. `-itlawdlfakeranging` is explicitly experimental and
insecure. The diagnostic probes can expose raw protocol timing/response data
via their diagnostics; review logs before sharing and never publish key
material or device identifiers.

Suggested use of the patch:

```sh
git apply --check experimental-auto-unlock-ranging.patch
git apply experimental-auto-unlock-ranging.patch
```

Use the project's build script for the target build after applying. Keep the
synthetic and probe paths opt-in while developing a real implementation.

---

## 7. Continuation plan for the next agent

### Hard gates, in order

1. **Confirm whether the intermediate firmware loader is itself authenticated
   by boot ROM/hardware.** This determines whether the LMAC hook remains a
   loader-bypass research problem or can proceed as an image patch. Record the
   exact evidence before implementing anything.
2. **Find a trusted fine RX timestamp for protected category-9 Watch
   responses.** Either:
   - bypass loader verification and hook the LMAC RX matcher/time-sync context
     so protected category-9 responses produce a fine RX-time notification; or
   - find an undocumented/alternative Intel firmware path that timestamps
     host-crafted Apple-IE protected FTM frames and returns authenticated RX
     timing;
   - or prove a different Watch-compatible measurement exchange is possible
     with the existing firmware TOF/time-sync engines.
3. **Make the measurement secure.** The ACK-arrival timestamp alone is
   spoofable. Any real path must bind timing/measurement to the session key and
   Watch authentication/HMAC material, reject stale/missing/inconsistent
   samples, compute real RTT/distance, and fail closed. Do not claim security
   without independent review.
4. **Replace synthetic injection with real samples** in the result contract:
   real peer matching, real flags/status/valid count/sample count/distance,
   proper event ordering, and removal of synthetic fallback from any proposal.
5. **Fix latency and compatibility:** reduce the ~5 s session-timeout wait
   toward the native ~300 ms path; test across Watch models/watchOS versions and
   multiple macOS builds; keep the verified-build gate conservative.

### Open technical questions

- Is the loader image signed and checked by hardware ROM, or is only its own
  verifier trusted? How does the loader validate its own image and each CPU
  image?
- Which LMAC path classifies protected category-9 responses once the CCMP
  header is stripped/decrypted? Can a hook or configuration make that path emit
  the measurement notification with the RX timestamp?
- Does the Intel PHY/firmware expose a fine RX timestamp for arbitrary
  protected management frames? If only TX/ACK timestamps exist, can a
  challenge-response exchange make ACK arrival non-spoofable and authenticated?
- What are the exact Watch-side role/session arming conditions and HMAC
  verification requirements? Do all Watch models/watchOS versions accept the
  crafted CE/vendor-IE fields and return identical burst shapes?
- What is the exact meaning/units of the Watch's PHY fine TOA field and vendor
  timing block? Can either be combined with trusted local timestamps in a way
  that defeats relay/distance-reduction?
- Do other Watch models/macOS versions use other role values, keys, or
  capability bits?
- Can the native-style channel/availability-window scheduling be made robust
  without an external probe flag?

### Do not re-investigate (retracted / closed)

- **Capability query is not the gate** in the tested working flow; the tested
  macOS build sends START directly and never relies on the ranging capability
  query.
- **Acknowledge enable alone is not enough**; availability-window state and
  over-air rangeable promotion are separate requirements.
- **The Watch is not silent**: the tested Watch broadcasts normally on channel
  6 and advertises rangeable once the attempt reaches the ranging phase.
- **The earlier no-response runs were not because the Watch responder was
  unarmed.** They used the peer address as the unicast BSSID; the Watch ACKed
  those frames at the MAC but dropped them before its TOF parser. Native AWDL
  wildcard BSSID and duration framing made the Watch answer reliably.
- **The old universal role-4 gate was wrong.** Observed role on the tested
  hardware was 3; verify role values per machine/Watch model.
- **The old 448-byte header layout was wrong.** The peer-identifier field must
  match the pending START peer; writing a timestamp there causes the kernel to
  discard the result. The sample count must be nonzero.
- **Posting synthetic events inline in the authenticate handler races the
  kernel start path**; defer them on the work loop.
- **`phoneAutoUnlockSkipRanging` was not consulted** on the tested build and
  should not be used as an A/B conclusion.
- **The old "Broadcom status-credit / running-average" sample-filter model was
  wrong**; the active userspace filter is RTT status plus PHY error checks.
- **The old "CoreWLAN/CoreLocation object computes shouldUnlock" model was
  wrong**; the real recommendation bridge is in `nearbyd`'s ranging session
  decision, delivered through NI delegate callbacks.
- **The location-command parser has no hidden vendor-IE field.** The firmware
  has handlers for all six location commands, and they read only documented
  request structures; undocumented command IDs fall through to the default
  handler. Further sweeps of that parser are closed.
- **Plain standard public-action FTM is ignored by the Watch's ranging
  response logic**; the Watch requires its protected exchange, Apple timing
  IE, and session state.
- **The protected category-9 frame classifier/bypass behavior is understood**:
  the firmware's TX time-sync classifier does not match category-9 plaintext,
  but the software-CCMP PN trick makes the first payload bytes look like a
  category-4 FTM Response and yields a confirm. This provides TX timestamps
  only, not an RX timestamp for the Watch response.

### Validation checklist for a future real implementation

- [ ] Loader verification status documented with reproducible evidence.
- [ ] Real Watch exchange still decrypts/parses 100% with no probe-only bypass
      needed, or a documented replacement exchange interoperates.
- [ ] Trusted fine RX timing exists for authenticated Watch responses (not just
      TX ACK arrival), with source/units recorded.
- [ ] Result record carries real peer, real RTT/distance, real sample/valid
      counts, and passes `airportd`/`nearbyd`/`sharingd` end to end.
- [ ] Relay/distance-reduction/spoofing tests fail closed; no synthetic
      fallback on the production path.
- [ ] Latency measured and compared with native ~300 ms reference.
- [ ] Tested on multiple Watch models/versions and macOS builds.
- [ ] No identifiers, key material, raw captures, or private logs exposed.

---

## 8. Provenance and disclosure

Hardware measurements and tests were performed by the machine owner with
AI-assisted implementation and analysis. Static protocol and firmware analysis
was performed locally. No device identifiers, key material, raw captures, or
private logs are included in this document or the companion patch.


---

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
- Result samples carry authenticated hardware RX RSSI/channel and a
  hardware-derived SNR estimate when the driver's hardware noise floor is
  valid; unsupported native fields stay zero.
- RTT and distance remain synthetic zero. This is not equivalent to native
  secure ToF ranging.
- Protected request TX uses the firmware CCMP key slot with a CSPRNG-seeded
  transmit sequence; protected Watch response RX uses firmware/hardware CCMP
  through a temporary Watch peer station and key slot, with no driver-side
  CCMP decrypt fallback.
- Key-fingerprint history is enforced per boot in memory; persistent
  cross-boot storage is not included.
- On failure it stays fail-closed: no valid event-85 result is posted when the
  authenticated exchange or the gate fails, and there is no automatic
  distance-0 fallback.
- On one Intel test machine the hardened path completed the protected exchange
  end-to-end and unlocked with `errorCode: 0` and `withinRange: true`. The
  staged metadata/firmware-TX/retry/timing-check additions were subsequently
  hardware-tested end-to-end (12 authenticated frames, 4 samples, minimum
  burst RSSI `-34 dBm`) and unlocked.
- Final 2026-12-23 hardware validation after the review hardening pass
  (MFP-only key install, reserved RX station slot, tracked teardown/cleanup,
  key-residency reduction, serialized RX/workloop state with atomic filter
  snapshot, firmware-crypto/channel gating before RX queueing, RX queue
  wiping, 16-byte CCMP-key fingerprinting, bounded install retries, structural
  response parsing): the cleaned build completed the exchange and unlocked.
  Final source kext SHA-256
  `2bb5b9deb1c530b2f1019ae46ff1928cc4ac24d1eccba807424f5270a3c18bb2`.
- Security posture remains experimental and opt-in: this is authenticated-RSSI
  completion, not native secure ToF/distance verification; local relay or RF
  amplification can still defeat it, and no persistent cross-boot key-reuse
  store is included.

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
- Each request round waits up to 60 ms for the first response and is retried
  at most twice (`kItlHybridRoundTimeoutUS`, `kItlHybridMaxRoundRetries`).
  Failed submission attempts also consume the retry budget; partial bursts and
  exhausted retries fail closed; round pacing follows the observed ~30 ms
  request interval.
- Four complete authenticated bursts are required; missing/extra/malformed
  frames fail closed.

### Host timing bounds and Watch timing consistency

- Request-to-first-response bound: 150 ms.
- Intra-burst frame-gap bound: 100 ms.
- A partial burst with no next frame within the intra-burst bound fails closed.
- Response timing metadata was observed to differ by response kind:
  - FirstFTM (188-byte body): no timing metadata block.
  - SecondFTM (169-byte body): a different vendor payload layout with no
    request-arrival-to-build elapsed field.
  - ThirdFTM (121-byte body): carries the protected timing metadata block
    with a u16 microsecond elapsed value.
- For ThirdFTM, the Watch-reported elapsed time is compared with the
  host-measured request-to-response elapsed time. Missing, malformed, zero or
  inconsistent ThirdFTM timing fields fail the exchange closed; applying the
  ThirdFTM parser to SecondFTM would reject a valid response because its
  layout has no such timing field.
- The allowed mismatch is controlled by a compile-time constant
  (`kItlHybridWatchTimingToleranceUS`, currently 50 ms) and can be tuned if
  target AWDL scheduling requires a wider margin. In the successful hardware
  test, Watch ThirdFTM elapsed was ~24.3 ms vs ~25.8 ms host elapsed.
- These checks are defense-in-depth against delayed/queued relays and timing
  anomalies only. The Watch-reported elapsed value is not used to populate
  RTT/distance, and the checks do not stop a local or low-latency relay.

### Key handling

- Firmware key-slot cleanup on success, cancel, timeout, replacement, stop and
  detach.
- Full hybrid state and published result wiping on shutdown/detach.
- Volatile wiping of key material, key-install commands, command handoff
  structures and CCMP/AES temporary buffers.
- SHA-256 fingerprints of the 32-byte AUTH key material are checked against a
  256-entry in-memory history; reusing any key seen in the current boot
  (including non-adjacent reuse) fails closed. Full history fails closed.
- The fingerprint history resets on reboot by design. Persistent cross-boot
  storage is not included in this patch set; an attempted file-backed store
  was removed before adoption to avoid adding a boot-time VFS dependency.
- Raw previous keys are not retained; fingerprints are never logged or
  published. The ForbiddenItlwm duplicate check stores only the SHA-256
  fingerprint, not the 32-byte AUTH key or its 16-byte CCMP prefix.
- The hybrid engine wipes its raw key copy immediately after installing both
  firmware key slots. Teardown invalidates slots using a zeroed key buffer and
  station IDs, so the raw key is not kept for session cleanup.
- Key-slot and temporary-station teardown is tracked: failed teardown remains
  pending, is retried with bounded backoff, and blocks new hybrid sessions
  until it succeeds or the firmware generation changes. A firmware restart
  mid-session aborts the session and discards old firmware state cleanly.
- Key installation requires the MFP key flag for both the TX listener slot and
  the temporary RX peer slot; there is no non-MFP fallback.
- The early RX filter snapshots atomic scalar fields (addresses packed into
  words) behind a sequence counter. Only frames whose descriptor reports
  successful firmware CCM decryption and MIC, on the expected channel, are
  queued for the gated workloop; queue entries are wiped after processing and
  on shutdown.
- Install failures have bounded retries with backoff and fail the session
  closed when exhausted. The duplicate/reuse fingerprint now hashes the
  16-byte CCMP key prefix actually installed in firmware (not only the full
  32-byte AUTH blob).
- TX CCMP PN/sequence starts from a cryptographic random 47-bit value with
  headroom for the exchange and overflow/zero guards.
- Key material is never logged or published in diagnostics.

### Protected-frame crypto path

- Protected request TX uses the firmware CCMP-128 key slot installed on the
  monitor-station key entry and a CSPRNG-seeded initial transmit sequence, so
  the driver hands plaintext protected Action frames to firmware on that path.
- Firmware RX decryption matches the frame source against the firmware station
  table, while the listener station has a wildcard address. For each ranging
  session the driver therefore creates a temporary firmware station for the
  Watch peer on a free AWDL peer station slot, installs the same CCMP key on
  it, and lets firmware decrypt/MIC-check the protected responses. The
  temporary station and both key slots are removed/cleared on success, cancel,
  timeout, replacement, stop, and detach.
- Only firmware-decrypted responses are accepted. There is no driver-side
  CCMP decrypt fallback. If no free peer station slot or RX key slot is
  available, the session fails closed.
- Driver-side key material is limited to the brief AUTH-to-firmware install
  path (plus key-fingerprint history); the raw key is wiped after key-slot
  installation and is not retained for cleanup. CCMP decryption/authentication
  is no longer done in the driver.

### Result metadata and gating

- RSSI and channel are taken only from authenticated protected Watch responses.
- Each burst uses the median of its three authenticated RSSI samples; completion
  uses the minimum of the four burst medians.
- SNR is derived per authenticated response from the driver's hardware-reported
  noise floor when that value is valid (`sc_noise` in a plausible range), uses
  the per-burst median only when all three samples are valid, and otherwise
  stays zero rather than being fabricated.
- Threshold is `-68 dBm` by default and clamped to `[-120, -20]`.
- Lowering the threshold weakens the gate; `-120` disables it explicitly and
  must be treated as unsafe.
- BER, peak ratio, core IDs, PHY error, group-delay variance, RTT flags/status/
  time and distance stay zero: the Intel RX descriptor does not expose
  confirmed values for those fields, and `RTT=0` preserves the result contract.
  The kernel overwrites the sample result timestamp in `rangingResult`.
- No synthetic distance-0 fallback exists when the exchange or gate fails.

## Difference from native secure ranging

| Aspect | Native secure ranging | This hybrid path |
|---|---|---|
| Protected exchange | Protected Apple ranging exchange | Same protected request/response exchange and CCMP key material |
| Protected-frame crypto | Hardware/firmware CCMP on both directions | Firmware TX CCMP with a CSPRNG-seeded sequence; firmware RX CCMP/MIC via the reserved temporary Watch peer station |
| Distance measurement | Trusted fine RX timing / ToF measurement | No trusted fine RX timing for protected category-9 responses; timing remains synthetic |
| RTT/distance fields | Real measured values | `RTT=0`, `distance=0` |
| Result metadata | Full native RSSI/SNR/BER/PHY/timing fields | Authenticated RSSI/channel, hardware-derived SNR when available, zeros for unavailable fields |
| Completion decision | Physical range/time measurement and result validation | Authenticated exchange plus RSSI gate |
| Exchange pacing | Native ranging state machine with retries | Observed ~30 ms cadence, 60 ms per-round timeout, up to two retries; partial bursts fail closed |
| Watch-reported timing fields | Part of measurement data | ThirdFTM timing metadata parsed only for an authenticated consistency/anti-delay check; not used for RTT/distance |
| Replay/freshness | Session-layer fresh-key protection plus Apple protocol/result checks | Session-layer fresh key is the primary defense; in-boot fingerprint history fails closed; no persistent cross-boot store; CCMP PN, dialog/follow-up, state and timing checks cover the protected exchange |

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

- Freshness is primarily handled at the session layer: per-attempt session key
  provisioning makes an old protected exchange fail CCMP MIC under the new
  key. This is the same high-level model Apple relies on; the protected
  ranging frames themselves do not carry a host-issued challenge nonce.
- Within a boot, repeated key material fails closed via the in-memory
  key-fingerprint history, including non-adjacent reuse. Consecutive
  successful unlock attempts with this check active are consistent with fresh
  per-attempt keys in the tested flow.
- The key-fingerprint history is in RAM and resets on reboot. If the Watch
  reuses a stored key across reboots and no fresh challenge exists, an old
  complete protected exchange could be replayed. Persistent fingerprint
  storage is not included in this patch set; local storage/attestation would
  be needed for a stronger cross-boot check, and is not available as a
  driver-only trust boundary.
- The Watch response authentication blob is keyed from Watch-local timing with
  fixed counters and no host-issued nonce. Host-visible absolute Watch timing
  is only exposed in unauthenticated timing fields, which can be spoofed or
  replayed. It therefore authenticates frame origin/integrity, not freshness
  if the session key repeats.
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
  responses (implemented).
- Populate result fields only from genuinely available hardware RX metadata:
  authenticated RSSI/channel and hardware-derived SNR when the noise floor is
  valid (implemented); leave BER/PHY-error/peak-ratio/core/group-delay and
  timing fields zero rather than fabricating them.
- Tighten exchange pacing, bounded retries, partial-burst failure and timing
  checks (implemented; round timeout/tolerance constants remain tunable).
- Structurally parse and bounds-check every response layout and its nested
  IE/TLV chain, rejecting unexpected lengths, tags, offsets or trailing bytes
  (implemented; unknown layouts fail closed).
- Serialize all hybrid state transitions in the gated workloop; the RX task
  only snapshots a published filter and enqueues candidate frames for the
  workloop to validate (implemented).
- Track and retry teardown failures, require MFP-only key installation, reserve
  the temporary RX station slot, and avoid retaining raw keys in RAM
  (implemented and hardware-validated).
- Use firmware/hardware CCMP for protected request TX and protected response
  RX using a reserved temporary Watch peer firmware station, with no
  driver-side CCMP decrypt fallback (implemented and hardware-validated); this
  improves key-handling surface and fidelity but provides no fine timing.
- Remaining protocol-compatible work is mainly calibration/robustness: calibrate
  SNR validity and timing constants across AWDL scheduling states, and
  stress-test peer-slot exhaustion and firmware-restart cleanup.
- Cross-boot fingerprint persistence could reduce the reboot-replay residual,
  but is not included here because a boot-time/kext storage dependency was not
  acceptable; any future attempt needs a safer non-boot-blocking design and
  explicit tamper/rollback caveats.
- Keep the feature opt-in and clearly labeled insecure.

## What requires hardware, firmware or protocol changes

- **Trusted fine RX timestamp for protected category-9 frames:** required for
  real ToF/RTT and real distance gating. The stock driver/firmware path does
  not expose it; the remaining route is firmware/hardware support or a
  different Wi-Fi chipset. Modifying the Intel firmware timestamp path is
  blocked by the firmware verification/trust boundary in the current setup.
- **Hardware RX CCMP for listener peer responses:** implemented using a
  temporary Watch peer firmware station + key slot; if no station slot is
  available the exchange fails closed. Further production hardening would
  reserve that slot explicitly instead of borrowing a free AWDL peer slot.
- **Host-issued freshness challenge or authenticated absolute Watch timing:**
  would address replay/freshness without relying on RSSI; this is a protocol
  change and cannot be added by the driver alone.
- **True relay/amplification resistance:** requires a physical-layer time or
  range measurement authenticated to the exchange; RSSI cannot provide it.

## Patch layout and verification

The hardened change is provided as eight per-file patches for the current
upstream base (`v0.8.0-alpha.1`):

1. `01-auto-unlock-ranging-header.patch`
2. `02-airportitlwm-ranging.patch`
3. `03-airportitlwm-accessor.patch`
4. `04-airportitlwm-skywalk-interface.patch`
5. `05-airportawdl-coex-protection.patch`
6. `06-autounlock-ranging-hooks.patch`
7. `07-iwx-ranging-exchange.patch`
8. `08-awdl-peer-slot-reservation.patch`

The patch series applies cleanly in order to a clean tree. The hardened build
that was previously deployed and hardware-validated completed the Watch unlock
described above (kext SHA-256
`aaf786ebb485be8335c05d020a8d1cdd20a506c46a95dbb3f2e53aa3204ffa88`). The
staged fidelity additions described in this document (SNR metadata, firmware TX
CCMP, bounded round retries and ThirdFTM Watch timing check) were
hardware-validated end-to-end on the same Intel test machine (4 rounds, 12
authenticated frames, 4 samples, minimum burst RSSI `-34 dBm`, unlock
succeeded). The clean patch-series build after removing temporary diagnostic
body capture is kext SHA-256
`2bb5b9deb1c530b2f1019ae46ff1928cc4ac24d1eccba807424f5270a3c18bb2` (review
hardening pass). Hardware validation after the first cleanup pass reported all
12 responses firmware-decrypted with no software fallback and unlock with
minimum authenticated burst RSSI `-33 dBm`; after the second hardening pass
and the review pass (bounded install retries, RX crypto/channel gating,
atomic RX filter, queue wiping, 16-byte key-prefix fingerprint) the clean
build again unlocked successfully. A stricter fixed-body/TLV-content check
was tried during the review pass but hardware showed real responses vary in
those contents, so structural IE/TLV/bound validation remains and those
content assumptions were reverted. The cleanup passes also removed debug
diagnostics, dead software-TX/RX crypto paths, strict ThirdFTM marker offset,
bounded failed-retry accounting, and 50 ms timing tolerance.

## Non-claims

- This is not native secure ToF ranging.
- RSSI is not a distance bound.
- A local relay or amplifier can still defeat it.
- The feature is experimental, opt-in, default off, and should not be presented
  as equivalent to Apple's secure ranging.
