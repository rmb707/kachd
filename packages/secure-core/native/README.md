# kachd-secure-native (`kachd_secure`)

A native transaction engine around the existing OpenMLS engine in
`packages/secure-core/spike` (path dependency `../spike`; no crypto is
reimplemented here). It runs every MLS operation through a
prepare / persist / confirm protocol. Ciphertext, plaintext and key packages
leave the library only after the state that produced them has been sealed and
handed to the host (`docs/realign/ENCRYPTION-DESIGN.md` §5.3).

This is an **integration candidate**. It is not a production MLS policy or
delivery implementation, and it has not been audited. It includes the native
first-enrollment ceremony (see [Enrollment](#enrollment)), which is neither an
auth issuer nor automatic. App
sending stays disabled until those layers exist (see [Known limits](#known-limits)).

Licensed under **ANC-1.0** (Apache 2.0 + NO CLAUDE License) (see root `LICENSE` and `NOTICE`). Standalone crate with its own
`[workspace]` and `Cargo.lock`.

## Build and test

Use the one shared target cache:

```sh
cargo test --locked                # unit tests + tests/ffi.rs through the C ABI
cargo build --release --locked     # libkachd_secure.{dylib,so,a}
```

- Crate types: `cdylib`, `staticlib` and `rlib` (the rlib is for the tests).
- Release keeps `panic = "unwind"`, so the FFI boundary can catch panics.
- Declared minimum Rust1.91 follows the pinned OpenMLS dependency; only installed rustc1.95.0 has been tested.
- Dependency pins match `packages/kachd_native/native`.
- The spike is `cdylib`+`rlib`, so its rlib has no hash suffix in the shared
  target. A standalone spike build (for example its regression run with
  `--features verbose-errors`) overwrites the one native links against. Run
  `cargo clean -p kachd-secure-core-spike` between the two.
- Enrollment adds `ed25519-dalek =2.2.0`, `p256 =0.13.2` (`ecdsa`) and
  `hkdf =0.12.4` (versions already in the OpenMLS graph) and
  `bip39 =2.2.2` (`default-features = false`, `zeroize`; English wordlist).
  New lockfile packages: `bip39 2.2.2`, `bitcoin_hashes 0.14.101`,
  `hex-conservative 0.2.3`, `arrayvec 0.7.8`.

## ABI

See `include/kachd_secure.h`. It has the same owned-response contract as `kachd_legacy`:

```c
uint8_t *kachd_secure_call(const uint8_t *input, size_t len, size_t *out_len);
void     kachd_secure_free(uint8_t *output, size_t len);
```

- Requests are at most 48 MiB (`maxRequestBytes`).
  - NULL input, `len == 0` or an oversized `len` is rejected before anything is read.
  - Only the documented pointer contract is assumed.
- Free a response only with `kachd_secure_free(ptr, out_len)`, which zeroizes it.
- The caller zeroizes its own request buffer.
- A panic becomes `internal_error`. If a panic poisons the registry, every
  session is dropped and zeroized.
- Calls are synchronous and serialized by one process-wide lock. Run them on a
  background isolate.
- Parsing rules:
  - Every string field borrows from the input. A string containing a JSON
    escape is `invalid_input`; hex, base64url and IDs never need one.
  - Unknown fields are `invalid_input`.
- Responses are `{"ok":true,"data":{...}}` or `{"ok":false,"error":{"code":C}}`.
  `C` is one of:
  - `invalid_input`, `not_open`, `busy`, `capacity`
  - `snapshot_rejected`, `operation_conflict`, `journal_full`
  - `stale_transaction`, `state_too_large`, `command_failed`, `internal_error`

  Errors carry no detail, input or key material.

## Encodings and identifiers

- **Bytes:** lowercase hex in commands and results. `storageKey` and
  `snapshot`, enrollment fields and signed contact-list fields are unpadded base64url.
- **`accountId` and `deviceId`:** 1–128 bytes of `[A-Za-z0-9._:-]`.
- **`operationId`:** 8–64 bytes of `[a-z0-9-]`; a lowercase UUID fits.
  - The host generates it. It is also the outbox/inbox ID.
- **`handle` and `transactionId`:** 32 lowercase hex characters (128 random bits).
- **`snapshotSha256`:** 64 lowercase hex characters.
- **Registry:** at most 8 sessions per process, and one per (account, device).
  - A second `open` of the same scope is `busy`.
  - A ninth open is `capacity`.
  - The library never evicts a session.
- **Access:** a request reaches a session only when account, device and handle
  all match. Anything else is `not_open`.
- **Paths and environment:** none are read. There is no runtime override.

## Operations

| op | request fields | data |
|---|---|---|
| `version` | – | `{abiVersion:1, snapshotVersion:1, enrollmentVersion:1, deviceListsVersion:1, ownDeviceListsVersion:1, ownMembershipVersion:1, authorityHistoryVersion:1, ownHistoryMembershipVersion:1, historyArchiveVersion:1}` |
| `open` | `accountId, deviceId, storageKey` (32 B), `snapshot?`, `records?` | `{handle, version, revision}`; with `records`: `version:2` plus `stale`, `migrationPending` |
| `prepare` | `accountId, deviceId, handle, operationId, command` | `{transactionId, snapshot, snapshotSha256, revision}`; with records also `records:[{name, record}]`, `obsolete:[name]`; or `{replayed:true, revision}` |
| `confirm` | `…handle, transactionId, snapshotSha256` | `{revision, operationId, result}` |
| `abort` | `…handle, transactionId` | `{aborted:true}` |
| `pending` | `…handle` | `{revision, results:[{operationId, result}]}` |
| `close` | `…handle` | `{closed:true}` (idempotent; a non-matching scope is a no-op) |

`open` without a snapshot starts an empty device at revision 0. It returns no
rows and no keys.

### Lifecycle

1. **`prepare`**
   - Rebuilds a fresh spike `Engine` from a copy of the committed rows.
   - Runs the command and applies the engine's returned `Diff` to the copy.
   - Journals the result under `operationId`, together with a SHA-256 digest
     of the validated command.
   - Seals the new state and returns only the sealed snapshot, its SHA-256, a
     `transactionId` and the new revision.
   - Leaves the committed in-memory state unchanged. Only one transaction can
     be staged at a time; a second `prepare` is `busy`.
2. **Persist.** The host durably writes the snapshot, replacing the previous one.
3. **`confirm`**
   - Requires the matching `transactionId` and `snapshotSha256`.
   - Promotes the staged state and returns the result.
   - A wrong or forged confirm is `stale_transaction` and leaves the staged
     work in place.
4. **`abort`** drops the staged state. Nothing is committed or released.
5. **Crash after persist, before confirm.** Reopen with the persisted
   snapshot. `pending` returns the journaled results, so the same wire bytes
   and outbox IDs are replayed exactly.
6. **Repeated `prepare` of the same operation**
   - With the same `operationId` and the same command, it returns
     `{replayed:true}` without advancing state. Read the result with `pending`.
   - With the same `operationId` and a different command, it is `operation_conflict`.
7. **`close`** drops the key, the committed state and any staged work.

The SHA-256 check sequences confirm against prepare. It **does not prove**
that the host fsynced anything. The host is trusted to:

- confirm only after the write is durable;
- abort only when the write definitively failed. If the outcome is unknown,
  close and reopen from whatever the store holds. An aborted retry
  re-encrypts at the same sender generation, which is safe only because the
  aborted wire never left the library;
- keep the newest snapshot. The library cannot detect a rollback to an older
  snapshot, or a fresh `open` without one.

### Journal

- Limits: at most 32 entries and 2 MiB in total (`operationId + 32 +
  resultJson` per entry).
- Entries are never evicted silently. When the journal is full, every new
  operation is `journal_full`, except `acknowledge_result`.
- A result that would push the journal over 2 MiB is also `journal_full`.
  Nothing is staged.
- `acknowledge_result {targetOperationId}` is itself prepared and persisted.
  - It removes the entry, returning `removed:true`; acknowledging a missing
    entry returns `removed:false`.
  - Use it only after the server accepted the operation or the host consumed
    its result.
  - It is not journaled itself (so it never needs its own ack) and is
    idempotent.
  - After an ack, the host must not reuse that `operationId`; dedupe after
    ack is the host's job.

### Commands

`command` is externally tagged: `{"<name>": {...}}`.

| command | fields | result `kind` |
|---|---|---|
| `create_identity` | `{}` (once per device) | `identity_created` |
| `key_packages` | `count` 1–10 | `key_packages {keyPackages:[hex]}` |
| `create_group` | `groupId` (1–64 B), `roster` (RosterJson) | `group_created {groupId, epoch}` |
| `commit` | `groupId, adds?` (≤32 key packages, ≤16 KiB each), `removes?` (≤32 leaf indices), `roster?`, `aad?` (≤512 B), `forcePath?` | `commit {groupId, epoch, commit, welcome?, groupInfo?}` |
| `merge_pending` | `groupId` | `merged {groupId, epoch}` |
| `clear_pending` | `groupId` | `pending_cleared {groupId, epoch}`; only after definitive server rejection |
| `join_welcome` | `wire` (≤1 MiB) | `joined {groupId, epoch}` |
| `encrypt` | `groupId, plaintext` (≤64 KiB), `aad?` (≤512 B) | `ciphertext {groupId, epoch, wire}` |
| `process` | `groupId, wire` (≤64 KiB), `expectedAad` (required, ≤512 B; `""` = empty) | `application`, `proposal`, `commit_processed`, `own_message`, `own_pending_commit` or `rejected` |
| `acknowledge_result` | `targetOperationId` | `acknowledged {targetOperationId, removed}` |
| `create_enrollment_draft` | `platform` (`android`\|`ios`\|`macos`\|`windows`\|`linux`; `web` is `invalid_input`), `timestamp` (ms, ≤ 2^53−1). The wasm32 (browser) build refuses this and `confirm_enrollment` outright (`command_failed`) | `enrollment_draft {phrase, challenge:[3 indexes]}` |
| `confirm_enrollment` | `words` (exactly 3, ≤32 B each; `words[i]` answers `challenge[i]`) | `enrollment_bundle {listBody, listSignature, wrap}` |
| `sign_device_challenge` | `nonce` (32 B, base64url) | `device_proof {signature}` |
| `verify_device_chain` | `userId` (contact UUID), `lists` (1–32 signed lists), `allowFirstUse?` (default false) | `peer_identity` observation; no automatic AIK replacement |
| `peer_identity` | `userId` (contact UUID) | `peer_identity` current persisted pin/status/evidence |

- **RosterJson** is the spike's shape: `{kind, conversation_id, owner,
  members:[16-byte hex], meta_commitment, version}`, with at most 256 members.
- **`create_identity`:** the credential identity is always
  `kachd/v1/<accountId>/<deviceId>`. The caller never chooses it.
- **`commit`** leaves the commit pending. Send it, then call `merge_pending`
  after the delivery service accepts it. Nothing merges automatically.
- **`process`:**
  - Runs with the spike's `run_keep` semantics and `reject_member_public = true`.
  - A message that advanced receiver state but failed is journaled as
    `rejected {groupId, epoch, reason:"invalid_message"}`.
  - `expectedAad` is checked inside the engine before merging or queuing. A mismatch gives `rejected {reason:"aad_mismatch"}` with no plaintext
    and no summary. The advanced state is still persisted.
  - A replayed message, or one whose key was already burned, changes nothing
    in OpenMLS, so it is `command_failed`.
  - A failure that changed nothing is `command_failed`, with nothing staged.
- **Other failing commands** are `command_failed`. The spike rolls back, so
  nothing is staged or journaled.

### Enrollment

Explicit first setup of one device (design §4.1–4.4). The host decides when
to run it. Server challenge, OTP and policy live outside this library.

- **Scopes:** all three commands require `accountId` and `deviceId` to be
  canonical lowercase UUIDs (36 characters), otherwise `invalid_input`. Other
  commands keep the general ID rule.
- **Secrets:** every secret lives in one engine storage row
  (`kachd-native/v1/enrollment`, fixed binary layout in `src/enrollment.rs`).
  It reaches the host only inside the sealed snapshot, through the normal
  transactional diff. No result carries a private key, seed or scalar.
- **`create_enrollment_draft`**
  - Refused (`command_failed`) when any enrollment row exists.
  - Creates the MLS identity if absent, otherwise reuses it. `create_identity`
    afterwards is refused.
  - Generates, from the OS RNG and independently: the Ed25519 AIK seed (32 B),
    the P-256 device-auth scalar, 128-bit BIP-39 entropy (12 English words)
    and a 32-byte KDF salt.
  - Returns only `{kind:"enrollment_draft", phrase, challenge}`. `challenge` is
    3 distinct, ascending, 0-based word indexes, each uniform (rejection
    sampling). The phrase stays readable through `pending` until confirmation,
    so a crash after persist can still show it. Do not acknowledge the draft
    before confirming; the phrase would be lost and the draft cannot be redone.
- **`confirm_enrollment`**
  - Each answer is ASCII-trimmed and ASCII-lowercased, then compared with the
    challenged word. A wrong answer is `command_failed` with nothing staged.
  - Answers are not part of the command digest, so the journal never keeps a
    hash of phrase words. Re-preparing the same `operationId` replays.
  - Success returns `{kind:"enrollment_bundle", listBody, listSignature, wrap}`:
    - `listBody`: base64url of the exact UTF-8 JSON bytes
      `{"v":1,"user":<account>,"aik":<b64url Ed25519 pub>,"gen":1,"seq":1,"prev":<b64url 32 zero bytes>,"ts":<timestamp>,"devices":[{"id":<device>,"mls":<b64url MLS Ed25519 pub>,"auth":<b64url P-256 uncompressed SEC1, 65 B>,"platform":<platform>,"approve":false,"added":<timestamp>}]}`.
    - `listSignature`: base64url of `Ed25519(AIK, "kachd/devlist/v1\0" ‖ listBody bytes)`.
      The head hash `SHA-256(listBody bytes ‖ signature)` is computed server-side.
    - `wrap`: `{v:1, kind:"phrase", kdfSalt, nonce, wrapped, generation:1}`.
      KEK = HKDF-SHA-256(ikm = entropy, salt = kdfSalt, info =
      `"kachd/v1/aik-wrap/phrase" ‖ account UUID raw 16 B`). `wrapped` =
      AES-256-GCM(KEK, fresh 12-byte nonce, AIK seed) with AAD =
      `"kachd/v1/aik-wrap" ‖ account UUID raw ‖ u32be generation ‖ AIK pub`
      (32 + 16 bytes).
  - The same transaction erases the entropy and challenge from the row and
    drops every `enrollment_draft` result from the journal. After confirm, the
    phrase is not in the sealed state, `pending` or any later result.
  - The bundle stays in the journal under its `operationId` until
    acknowledged. Acknowledge it only after the server accepted it. A second
    confirmation or draft is refused; nothing is re-enrolled or replaced.
  - The AIK seed and auth key stay in the row for later authorized
    operations. `approve` is `false` until real OS user verification exists.
- **`sign_device_challenge`** (confirmed devices only, otherwise
  `command_failed`): returns `{kind:"device_proof", signature}`, the base64url
  raw 64-byte `r ‖ s` of ECDSA-P256-SHA-256 over
  `"kachd/ds-auth/v1" ‖ nonce (32 B) ‖ device UUID raw (16 B)`. That is the
  WebCrypto `ECDSA`/`SHA-256` raw signature format. No other payload can be signed.
  Each proof is a normal journaled prepare (new revision, full persist).
  Acknowledge every `device_proof` once it has been posted; 32 unacknowledged
  results fill the journal, after which everything except
  `acknowledge_result` is `journal_full`.
- A full journal also blocks `confirm_enrollment`, even though it would
  replace the draft entry. Acknowledge other results first.
- `abiVersion` stays 1; the commands are additive. A library without them
  answers `invalid_input` to the new command names.
- No recovery, reset, phrase-regeneration, unwrap or key-export command exists.
- `tests/fixtures/enrollment-public-v1.json` holds public-only vectors from
  one real run (list, signature, wrap shape, head hash, one proof). It has no
  phrase or private key, so its wrap cannot be opened.
- The host should trim answers before encoding them. A JSON escape (tab,
  newline) in an answer is `invalid_input` like any other escaped string.

### Size caps

| item | cap |
|---|---|
| request | 48 MiB (`maxRequestBytes`) |
| sealed root, or one sealed record | 8 MiB (otherwise `invalid_input` or `state_too_large`) |
| root plus every record (the whole state) | 32 MiB (`maxStateBytes`; was 8 MiB before per-group loading) |
| state rows | 65 536 |
| journal | 32 baseline entries + 1 reserved control result / 2 MiB total |

`journalControlCapacityVersion:1` adds one bounded overflow result for native
trust/history observations, retained ordered proposals or device nonce proofs.
It never increases pending-artifact capacity or the2MiB/8MiB aggregate limits.
All results still persist before release; ACK removes only its named result.
Count33requires a native control result; older32-count decoders reject it.
See [native publisher](../../../docs/api/native-ordered-publisher-v1.md).


Responses are bounded by these caps:

- `prepare`: the root and the touched records; the one-time migration returns every record, up to about 43 MiB of base64url;
- `confirm`: one journal result;
- `pending`: about 2 MiB plus framing.

## Snapshot format

Header: `"KSN1" ‖ u16 version ‖ u64 revision ‖ nonce[12]`.

- **Encryption:** AES-256-GCM under `storageKey` with a fresh random nonce for every seal.
- **AAD:** `"kachd-secure-native/snapshot\0" ‖ header ‖ u32 len ‖ accountId ‖
  u32 len ‖ deviceId`.
- **Plaintext:** repeats account, device and revision, followed by the
  identity flag, the sorted engine rows and the journal (`src/snapshot.rs`).
- **Rejection:** a wrong key, account, device or version, or any tampering or
  truncation, is `snapshot_rejected`.

## Record storage (snapshot format v2)

`recordStorageVersion:2`: record storage is the only host mode. `open`
requires `records` (an array, possibly empty); an `open` without it is
`invalid_input` (the whole-snapshot host mode was removed on November 7,
2026). `snapshot` is a `KSN2` root, or once a v1 snapshot, which the next
transaction migrates (the v1 reader is kept for that only; nothing writes
v1). Each transaction
returns the new root (`snapshot`, digest in `snapshotSha256`), only the
records it changed, and the names to delete after the root is durable.
Write them in one transaction where possible. Names carry the generation, so
a crash between record writes leaves the previous root openable. Records the
root does not reference come back in `stale`. Swapped, replayed, foreign,
missing or rootless records are `snapshot_rejected`. Layout, binding and limits:
`docs/secure/SNAPSHOT-SPLIT.md` (`src/records.rs`).

## Web devices (`webDeviceVersion:1`)

A browser never creates or holds the account identity key. The engine itself
enforces it: first enrollment refuses `platform: "web"` in every build, and
the wasm32 build refuses first enrollment entirely. A web device joins an
existing account by recovery admission (`prepare_recovered_device` with
`platform: "web"`, then `admit_recovered_device`); the AIK is used only
inside that transaction. The wasm32 build accepts only `web` there, so a
browser cannot list itself as an app device. The joined device is a
non-approving entry in the signed list that app devices and peers verify
with `verify_ordered_admission`. See `docs/secure/WEB-MLS-PLAN.md` Stage 3.

## Known limits

- Enrollment produces only the first signed list (`gen 1`, `seq 1`).
  Own/peer pins, authenticated history and signed revocation/admission are
  available as described below. Device linking, recovery/reset and full MLS
  roster policy remain pending (design §4.2, §6.2).
- Enrollment keys are not in an OS keystore and are not hardware-bound. They
  are as safe as the sealed snapshot and its storage key.
  - `rosterAfter` and the other commit summaries are raw `Engine` views of
    GroupContext. They are **not** a signed, authorized roster.
  - Policy R1–R6 is not enforced before merges.
- Native `process` now uses `Engine::process_checked`: authenticated routing AAD
  is checked before merging a commit or queuing a proposal. Rejected messages
  still persist consumed receiver keys. The old spike `process` entry remains
  available for its historical experiments; it is not the native adapter path.
- `clear_pending` discards an unaccepted local commit only after definitive
  server rejection. An uncertain response requires reconciliation, not clearing.
- Deliberately not exposed: `export_secret`/exporter, `group_info`,
  `external_join`, `leave` and `delete_group`. Calls need a real call-key protocol first.
- The Dart host in `packages/kachd_native` verifies snapshot hashes, uses
  SQLite WAL/FULL compare-and-swap commits and reopens on uncertain writes.
  OS-keystore provisioning, hardware rollback protection and a production
  delivery protocol remain required. Never load an older snapshot or mint a
  replacement storage key to conceal a missing one.
- Zeroization is best-effort:
  - Keys, the sealing buffers, decrypted snapshots, response buffers and the
    rebuilt engine's rows are wiped. So are the enrollment row, the
    ed25519-dalek/p256/bip39 key types (zeroize-on-drop), the phrase KEK and
    the released phrase string.
  - The HKDF PRK inside `hkdf 0.12` is not zeroized.
  - Copies made inside OpenMLS and its memory store are outside this crate's
    control.
- Not audited. No security or release claims.

Native enrollment capability: the host requires integer `abiVersion:1`, `snapshotVersion:1` and `enrollmentVersion:1` before any key/directory/state access. Missing or newer enrollment support requires a full signed native update; a Dart patch cannot add Rust commands. Additive unrelated version fields remain compatible.


### Contact trust candidate

`deviceListsVersion:1` advertises the two contact commands above. See
[the wire/state contract](../../../docs/api/native-contact-trust-v1.md).
Both commands use the same sealed snapshot, checkpoint, operation digest and
prepare/persist/confirm journal as enrollment. Native account/device scopes
must be UUIDs. They reject own-account TOFU: that pin must come from native
enrollment, not the DS.

First contact requires explicit `allowFirstUse:true`; it may anchor a latest
valid signed list without claiming its unseen earlier history. After pinning,
sequence gaps require intermediate signed lists, lower heads are rejected,
and a different AIK/generation never silently replaces the pin. Conflicting
signed history and identity-change candidates are retained as sticky evidence;
blocked contacts return no device list. There is no automatic clear/accept
command. One current signed body plus one conflicting signed body is kept so
both artifacts remain independently verifiable offline.

Results are **observations**, not a permission to send. `listVerified` means
signature/chain checks under a local TOFU pin, not a fully verified effective
device set. Revocation, own-account pin extraction, KeyPackage ownership,
inbound roster policy and DS membership are still required. A replayed
operation intentionally returns its historical receipt: use a fresh
`peer_identity` operation for current status and acknowledge consumed receipts.
Future native message authorization must read the persisted row itself, never
trust a host-supplied or replayed device list. Existing generic MLS commands
remain an integration prototype, not the protected messaging interface.

The native adapter now creates fresh groups with the G0-corrected
`PureCiphertext` policy; the existing member-public-message wrapper also remains
in place. This does not rewrite old prototype group configurations or claim
roster authorization. Sending/production rollout remain disabled.

Own-account trust adds `ownDeviceListsVersion:1`, `own_identity` and `verify_own_device_chain`. The anchor derives from confirmed native enrollment in a reserved sealed row; foreign AIKs cause non-sticky refusal, not replacement or lockout. See `docs/api/native-own-trust-v1.md` at the repository root. Revocations/effective-device and MLS policy remain required before sending.


Historical authority proofs add `authorityHistoryVersion:1`, `authority_history` and `verify_device_history`. Full exact signed proofs cache only when connected to an existing native own/peer pin; incomplete old rows can backfill to generation1 genesis. Cached historical forks retain both signed artifacts and block ordinary chain trust too. No first-use override, revocation-statement activation or send permission is added. Limits and integration holds: `docs/api/native-authority-history-v1.md`.


`ownHistoryMembershipVersion:1` additionally advertises atomic local retirement recovered from authenticated old history. Flutter requires all eight native versions before key/directory access, retains forward history and backfills native suffix gaps before setup readiness. No reset or second-device semantics are introduced. A synthetic old-row fixture tests missed removal/re-addition; it is not a preceding-binary artifact. See `docs/api/native-authority-history-v1.md`.


`historyArchiveVersion:1` adds lossless32-list zlib blocks and native-sealed head facts. Those9versions gate Flutter key/directory access. Old v1 rows are fully verified before migration; exact stored artifacts are reverified on access. Per-archive4MiB/4096lists and global8MiB bounds remain; the measured4096/32-changing-device cohort is not a multi-peer/unbounded-state claim. See `docs/api/native-history-archive-v1.md`.


`revocationIntentInspectionVersion:1` adds `inspect_revocation_intent` against a complete native-sealed reference history. The caller supplies an intent and reference sequence, never its own reference/pin. Positive results pass through persist/confirm and remain pending/effective:false; they are not permission, tombstones or server submission. This optional capability does not change the existing nine Flutter history gates. See `docs/api/native-revocation-intent-inspection-v1.md`. Ordered admission/native send policy and fresh signed-platform acceptance remain required.


The public Rust module `admission_commitment` supplies only domain-separated batch
root/count construction for subsequent ordered-admission work. It is not a C ABI
command or verification/send capability. Parent authority, exact intent signatures,
complete history, cross-batch replay and cutoff policy belong to the later state
processor. Native/server code consumes shared independently calculated fixtures;
see `docs/api/admission-batch-commitment-v1.md`. No v1 wire/state behavior changes.


`ordered_admission` adds a pure Rust verified-chain state with separate v2 wire
verification, historical tuple/key cutoffs, batch parent-state union, replay/fork
checks and exact proof export/rebuild against an expected final head. This is not
a C ABI/native storage operation or messaging permission. It now uses existing lossless history blocks and bounded compressed checkpoint
bytes;4096-revision/32-device component migration is qualified. Native aggregate
snapshot/pins/sealed checkpoint/sticky forks/own-device policy
and actual app integration remain. See `docs/api/ordered-admission-policy-v2.md`.


Ordered history uses explicit archive storage-v3; legacy decode stays onv2 and
rejects it. Public Rust proof()/rebuild() now use compressed bytes rather than a
raw proof-vector API; no published native C ABI changed. Component measurements
and launcher limitations are recorded in `docs/api/ordered-admission-policy-v2.md`.
No actual native state migration or feature activation has occurred.

`ownAuthPolicyVersion:1` fences fresh/replayed authentication and queued proof release against known native own retirement/conflict. Flutter requires this tenth capability before state/key access. Existing enrollment signing lineage and snapshot formats are preserved; no send/rollout activation. See `docs/api/native-own-auth-policy-v1.md` for transaction, legacy-history and already-released-signature limits.

`orderedAdmissionVersion:1` adds `verify_ordered_admission`/`ordered_authority`, native-origin proof reconstruction, one-slot history migration and sticky signed forks through sealed transactions. Storage-v2 pins/v4 history fence legacy readers; own auth consumes ordered exclusion. No recipient/MLS send or live rollout permission. See `docs/api/native-ordered-admission-v1.md` for exact ABI, bounded results and acceptance scope.


`deviceManagementVersion:2` adds the own-account `own_device_management` query: verified effective device IDs, exact head/sequence and local-device label for removal confirmation. Version 2 (November 7, 2026) adds each device's `platform` from the same verified list.

`groupLoadingVersion:1`: each operation loads only the groups it touches into the engine (see `docs/secure/SNAPSHOT-SPLIT.md`, "Per-group loading"); the state cap is `maxStateBytes`. It refuses incomplete/blocked/retired policy and exports no recipient tuples or send authority. Its receipt uses ordinary journal capacity, leaving the control reserve unchanged. See `docs/api/native-device-management-v1.md`.


`recipientKeyPackagesVersion:1` adds `inspect_dm_recipients`: current complete native own/peer histories, exact reviewed heads, local eligibility and permanent cutoffs bind every other eligible device to one cryptographically validated OpenMLS package. Typed Flutter observations use fresh IDs, scope checks and acknowledgement; stale observations are not send permits. Roster/DS/header/inbound policies still must enforce the resolver inside their own native operations before sending is enabled. See `docs/api/native-recipient-key-packages-v1.md`.

`dmGroupPreparationVersion:1` adds native-owned initial DM roster/header construction and a recoverable, unmerged commit/Welcome/GroupInfo. It consumes the native recipient resolver, retains exact public artifacts and local one-use package markers, fences prototype advancement and conditionally uses snapshot tags5/7 so older binaries refuse this policy state. Flutter validates framed immutable candidates and their cross-language hash. Delivery acceptance, inbound roster policy and application sending remain disabled/unimplemented. See `docs/api/native-dm-group-preparation-v1.md`.

`dmGroupAdmissionVersion:1` binds exact backend acceptance metadata to the retained native initial commit, merges through the sealed transaction and retains compact recovery after receipt acknowledgement. Conditional snapshot tags13/15 fence older pending-only decoders; generic messaging stays fenced. See `docs/api/native-dm-group-admission-v1.md` for the public-hash trust boundary, limits and recovery.

`dmGroupClosureVersion:1` records exact resolved candidates without altering any prior MLS private row or package-use marker. Native-local closure ordinals, conditional tags21/23/29/31, independent recovery and explicit durable Flutter retry are specified in `docs/api/native-dm-closure-and-retry-v1.md`; generic sending stays fenced and a signed native baseline is required.
