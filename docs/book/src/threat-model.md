<!-- llms: Who tamperlog protects against, what it assumes, and what is out of scope. -->

# Threat model

## What it protects

The rows of an audit chain after they are written: their content, their order and their number up to the last anchor.

## Who it protects against

| Attacker | Can | Detected? |
|---|---|---|
| Application role with write access | `INSERT` forged rows | Yes: without the key the hash is wrong (`event_hash_mismatch`) |
| Database administrator, no key | edit, delete, reorder, disable the trigger | Yes, up to the last anchor kept out of their reach |
| Database administrator, no key | delete the newest rows after the last anchor | No: anchor often |
| Someone with the key and the database | rewrite the whole chain | Only against anchors they cannot also rewrite |
| Someone with the key and the anchors | anything | No |
| Your application, compromised | append false events | No: they are valid events |

## Assumptions

- Keys are generated randomly (32 bytes or more), kept off the database host and never logged.
- At least one copy of the anchors is out of reach of whoever runs the database.
- The verifier runs on a machine the attacker does not control, with keys and anchors from trusted copies.
- SHA-256 and HMAC-SHA256 hold.

## Not in scope

- Confidentiality. Payloads are stored in clear text; encrypt fields before appending if needed.
- Availability. An attacker can delete everything; tamperlog tells you, it cannot restore it. Keep backups and exports.
- Proving when something happened to a third party. Use a timestamping service on your anchors for that.

## Defences in the code

- `#![forbid(unsafe_code)]` everywhere; hashing from RustCrypto (`sha2`, `hmac`).
- Keys are redacted in `Debug` and wiped from memory on drop.
- Every file line is parsed with size, depth and member limits; duplicate keys and lone surrogates are rejected.
- The parsers are fuzzed: export lines, records, canonical JSON, the verifier.
- The HTTP server compares tokens in constant time, refuses to start without one, and never logs keys or tokens.

Report a vulnerability privately: see [SECURITY.md](https://github.com/satyakwok/tamperlog/blob/main/SECURITY.md).
