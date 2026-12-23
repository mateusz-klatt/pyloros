# Card presentation for the hardware pilot

Each hardware pilot request requires one fresh card presentation on its
reserved reader. Begin observing that reader after acquiring its reservation.
The first valid observation sets the starting state. A card already on the
reader must be removed and presented again. If the reader starts empty,
the next observed presentation is sufficient to start one signing operation.

A presentation establishes that the reader observed a card arrive during
this request. Any requirement for a particular person to approve the request
needs a separate mechanism. Authentication succeeds only after the client
verifies the resulting signature against its pending challenge and enrolled
public key.

## Request lifecycle

1. Validate the request, reject expired or already-disconnected requests, and
   acquire the reservation for the selected reader. If a request already owns
   that reader, return busy immediately.
2. Take a fresh observation. If the reader reports a card present, wait for
   an explicit empty observation. If the reader reports empty, start waiting
   for a presentation. Reader disappearance or an unavailable reader ends
   the request.
3. Accept the first usable present observation after the explicit empty
   observation. A present card that is mute or otherwise unusable cannot start
   signing. Wait for another empty observation before accepting a new
   presentation if the first present observation was unusable.
4. Check that the request is still active immediately before signing. If its
   deadline expired or its client disconnected, end the attempt. Otherwise the
   presentation starts one signing call.
   - If the exchange with the card breaks off, for example because the token
     left the reader too early, the request waits for another presentation as
     in steps 2 and 3. It keeps its reservation, challenge, and deadline. One
     request makes at most three signing calls.
   - Any other failure ends the request: an error that the token returns, an
     unsupported token, a token profile that the request does not allow, or an
     unavailable reader.

   A later request acquires a new reservation and takes its own starting
   observation.
5. The same operation deadline applies to observation and signing. It does not
   move when a presentation fails. If the last presentation broke off, the
   request ends as a failed signature and not as a missing token. At expiry,
   discard any late result. Keep the reader unavailable until the worker has
   finished or has been stopped and the reader is confirmed available again.
   A daemon or driver call can still be active after the PC/SC client process
   exits. See [bounded reader operations](pcsc-deadline.md),
   the [worker deadline issue](https://github.com/mateusz-klatt/pyloros/issues/13),
   and the [pcsc-lite daemon transmit path](https://github.com/LudovicRousseau/PCSC/blob/master/src/winscard_svc.c#L3320-L3405).

On Linux, use the initial PC/SC state to establish the baseline and subsequent
state notifications to observe changes. A changed flag alone cannot establish
a presentation because PC/SC also reports other state changes. The pilot
requires an observed empty state followed by a usable present state. See the
[pcsc-lite state API](https://pcsclite.apdu.fr/api/group__API.html).

## Acceptance cases with a simulated reader

Use a fake monotonic clock and reader observations ordered by request.
Record calls to the simulated signer and the reservation owner.

| Scenario | Expected result |
| --- | --- |
| Empty at reservation, then usable card present before deadline | One signing call for this request. |
| Card present at reservation and remains present | Deadline expires with zero signing calls. |
| Card present at reservation, then empty, then usable card present | One signing call after the second presentation. |
| Card present with repeated state-change notifications and no observed empty state | Zero signing calls. |
| Empty, then present but mute, then usable without an intervening empty observation | Zero signing calls. |
| Empty, then present but mute, then empty and usable card present | One signing call after the new presentation. |
| Presentation arrives at the deadline | Deadline expires with zero signing calls. |
| Reader disappears while waiting and returns under the same name | Current request fails. The next request takes a fresh baseline. |
| A second request arrives while the first is waiting or signing | Second request returns busy. Only the owner can use subsequent observations. |
| First request completes and the card remains in place when the next request reserves the reader | The next request waits for removal and a fresh presentation. |
| The reader reports state changes while signing runs, and signing fails | No second signing call. The current request fails. |
| Client disconnects or its attempt expires before presentation | A later presentation starts zero signing calls. There is no new owner until cleanup completes. |
| Deadline expires while signing continues | Client receives a timeout. Discard any late result and retain the reservation. |
| Worker exits after a timeout but the reader backend is still busy | Keep the reader unavailable until backend recovery is confirmed. |
| The exchange breaks off, then the reader reports empty and a usable card | A second signing call for the same request and challenge. |
| The exchange breaks off and no empty state follows before the deadline | No second signing call. |
| The exchange breaks off for the third time | The request fails after three signing calls. |

These cases cover the dedicated-token hardware pilot in
[the remote reader contract](remote-reader.md)
([#14](https://github.com/mateusz-klatt/pyloros/issues/14)).

## Run the evaluation

The C++20 coordinator library (`pyloros_presentation` in
`include/pyloros/presentation.hpp` and `src/presentation.cpp`) implements all
seventeen acceptance scenarios above plus admission, deadline-boundary and
quarantine checks under CTest (`card_presentation`) on Linux, Windows and
macOS.

The C++20 pilot reader adapter (`pyloros_pilot_reader` in
`include/pyloros/pilot_reader.hpp` and `src/pilot_reader.cpp`) bridges
`ReaderCoordinator`, bounded PC/SC status observation (`watch_reader_status`),
exclusive card access (`with_card`), and unified multi-token signing
(`pyloros::token::sign_challenge` for PIV P-256, Mastercard CDA / Walletmor,
and Visa fDDA) under CTest (`pilot_reader`) using injectable clocks, reader
watchers, card sessions, and backend-recovery probes without touching physical
readers. Both the stateless HTTPS mTLS reader proxy (`RemoteReaderServer` /
`pylorosctl serve-proxy`) and local cryptographic PAM authentication
(`pam_pyloros.so [reader=...] [timeout_ms=15000]`) use `PilotReader` to enforce
fresh card presentation within a bounded deadline.

The standalone Python simulator also runs without a physical reader, card, or
PAM configuration change and exercises the same scenarios:

```sh
python3 -B examples/card-presentation/card_presentation.py
python3 -B examples/card-presentation/test_card_presentation.py -v
```

On Windows, invoke `python` instead of `python3`. Integration with the
out-of-process deadline supervisor and live hardware reader daemon remains
tracked in [#13](https://github.com/mateusz-klatt/pyloros/issues/13) and
[#17](https://github.com/mateusz-klatt/pyloros/issues/17).
