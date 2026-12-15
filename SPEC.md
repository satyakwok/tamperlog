# tamperlog format and verification, version 1

This is the reference for the hash format, the export and anchors files, and
the verification algorithm. A verifier built from it gives the same verdict
as `tamperlog verify` on every input. The words MUST, MUST NOT and MAY are
used as in RFC 2119.

Test material:

- `crates/tamperlog/tests/vectors/v1_*.json`: hash format vectors (payload in,
  canonical text, hashes out).
- `crates/tamperlog/tests/vectors/parity_ts_*.json`: vectors from the
  TypeScript writer that defined format v1.
- `crates/tamperlog/tests/vectors/verify/`: whole files with the expected
  `tamperlog verify --json` output.

`tools/verify.py` is an implementation of this document in Python, using only
the standard library.

## 1. Terms

- **Chain**: an ordered list of rows that share a `chain_id`.
- **Row** or **record**: one stored event.
- **hex(x)**: lowercase hexadecimal of the bytes `x`.
- **SHA-256**, **HMAC-SHA256**: as in FIPS 180-4 and RFC 2104.

## 2. Record fields

| Field | Type | Rule |
|---|---|---|
| `chain_id` | string | 0 to 128 chars of `[A-Za-z0-9._:-]` |
| `row_id` | integer | 1 for the first row, then +1 per row |
| `event_time` | string | see 2.1 |
| `event_type` | string | 1 to 128 chars of `[a-z0-9._-]`, first char `[a-z]` |
| `actor_type` | string | 1 to 128 chars of `[A-Za-z0-9._:@-]` |
| `action` | string | 1 to 64 chars of `[a-z0-9_-]` |
| `payload_canonical` | string | the canonical payload text (section 3) |
| `payload_hash` | string | 64 chars of `[0-9a-f]` |
| `prev_hash` | string or null | null for row 1, else 64 chars of `[0-9a-f]` |
| `event_hash` | string | 64 chars of `[0-9a-f]` |
| `key_epoch` | integer | 0 to 4294967295; writers use 0 to 2147483647 |

None of the string fields can contain `|`, so joining them with `|` (section
4) is unambiguous.

### 2.1 Event time

Exactly 24 characters, `YYYY-MM-DDTHH:MM:SS.mmmZ`, UTC, such as
`2026-01-02T03:04:05.678Z`:

- every `Y`, `M`, `D`, `H`, `S` and `m` is an ASCII digit;
- month 01 to 12, day 01 to the length of that month in the proleptic
  Gregorian calendar (February has 29 days when the year is divisible by 4 and
  not by 100, or divisible by 400);
- hour 00 to 23, minute 00 to 59, second 00 to 59 (no leap second `60`).

## 3. Canonical payload

A writer turns the payload, a JSON value, into `payload_canonical`:

1. A `null` payload becomes `{}`.
2. Encode the value with no whitespace:
   - `null`, `true`, `false` as is.
   - Numbers MUST be integers within -9007199254740991 to 9007199254740991
     (`+-(2^53 - 1)`), written in decimal with a leading `-` for negatives and
     no leading zeros, exponent or fraction. Any other number is rejected:
     the writer fails, it does not round.
   - Strings: `"`, then each character, then `"`. `"` becomes `\"`, `\`
     becomes `\\`, U+0008 `\b`, U+000C `\f`, U+000A `\n`, U+000D `\r`,
     U+0009 `\t`, any other character below U+0020 `\u00XX` with lowercase
     hex digits. Every other character, including `/` and all non-ASCII
     characters, is written as itself in UTF-8. This is what JavaScript's
     `JSON.stringify` produces.
   - Arrays: `[`, elements in order separated by `,`, `]`.
   - Objects: `{`, members sorted by key in byte order, each written as
     `key:value` and separated by `,`, `}`. Keys MUST be ASCII; an object with
     a non-ASCII key is rejected.
3. Nesting deeper than 128 arrays and objects is rejected. A canonical text
   longer than 1048576 bytes is rejected.

`payload_hash = hex(SHA-256(UTF-8 bytes of payload_canonical))`.

Verifiers do not re-encode payloads: they hash `payload_canonical` as stored.
A writer that produces non-canonical text still gets a chain that verifies;
the rules exist so that independent writers agree byte for byte.

### 3.1 Redaction (optional writer policy)

A writer MAY redact the payload before step 2. Redaction is not part of the
format and verifiers never apply it. tamperlog's opt-in rules (feature
`redact`) walk the value recursively:

- an object member whose key matches, case-insensitively and anywhere in the
  key, `api[_-]?key|secret|token|password|authorization|bearer|cookie|private[_-]?key|mnemonic|seed[_-]?phrase`
  gets the value `"[REDACTED]"` (the value is not walked further);
- a string that contains a match of
  `sk-[A-Za-z0-9]{8,}|[0-9]{6,}:AA[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY`
  becomes `"[REDACTED]"`.

## 4. Event hash

The hash input is the UTF-8 string

```text
prev_hash|payload_hash|event_type|actor_type|action|event_time|chain_id
```

with a null `prev_hash` written as the empty string. Example for row 1:

```text
|f50ddcc7c1237a601ee587b1104a24e30ac323fead8c5014046b44b5de3db0e1|user.login|user|login|2026-01-02T03:04:05.678Z|
```

- Epoch 0: `event_hash = hex(SHA-256(input))`. Anyone can compute it.
- Epoch n >= 1: `event_hash = hex(HMAC-SHA256(key_n, input))`, where `key_n`
  is the key of epoch n, at least 32 bytes.

A writer seals row `r` after row `p` with `row_id = p.row_id + 1` and
`prev_hash = p.event_hash`, or `row_id = 1` and `prev_hash = null` for the
first row, and uses the highest epoch it holds a key for.

## 5. Keys

A key spec is a string such as `1:<hex>,2:<hex>`:

- split on `,`; trim whitespace from each part; skip empty parts;
- split each part at the first `:`; the epoch is an optional `+` followed by
  decimal digits, from 1 to 2147483647; the key is hex (either case, even
  length) decoding to at least 32 bytes;
- a later part for the same epoch replaces an earlier one;
- an empty spec gives an empty key set.

Any other spec is an error.

## 6. Files

Both file types are JSON Lines: UTF-8, one JSON value per line, lines ended by
`\n`. A reader trims ASCII whitespace (space, tab, `\r`, `\n`, form feed) from
each line and skips lines that are then empty, wherever they are.

### 6.1 Reading a line

A reader MUST reject, as an input error:

- a line longer than 4194304 bytes before its `\n`;
- text that is not valid JSON (RFC 8259); `NaN`, `Infinity` and other
  extensions are not JSON;
- an object with the same key twice;
- a string escape that is a lone UTF-16 surrogate;
- nesting deeper than 4 levels, a string over 3145728 bytes, a key over 64
  bytes, an object with over 64 members, an array with over 64 items, or over
  256 values in the line.

Files written by tamperlog never come near these limits.

### 6.2 Header

The first non-empty line is the header, an object with these members:

| Member | Type | Rule |
|---|---|---|
| `format` | string | required; `tamperlog.export` or `tamperlog.anchors` |
| `version` | integer | required; MUST be 1 |
| `chain_id` | string or null | optional; required in exports |

A first line that is not an object with a `format` member means the header is
missing. Unknown members, a different format, or a different version are
errors. An export's `chain_id` MUST follow the rule of section 2.

```text
{"format":"tamperlog.export","version":1,"chain_id":"billing"}
{"format":"tamperlog.anchors","version":1}
```

### 6.3 Export: `tamperlog.export` version 1

The header, then one record per line in `row_id` order, as an object with
exactly the members `v`, `chain_id`, `row_id`, `event_time`, `event_type`,
`actor_type`, `action`, `payload_canonical`, `payload_hash`, `prev_hash`,
`event_hash`, `key_epoch`.

Types are checked when the line is read; a wrong type is an input error:

- `v`, `key_epoch`: integers from 0 to 4294967295; `row_id`: integer from 0
  to 18446744073709551615. A number written with a fraction or exponent, such
  as `1.0`, is not an integer.
- `prev_hash`: string or null, and MAY be left out (read as null).
- every other member: string.
- `v` MUST be 1.
- a missing member other than `prev_hash`, or a member not in the list, is an error.

The values themselves (section 2 rules) are checked during verification, where
a bad value gives the verdict `broken` / `invalid_record`, not an input error.

### 6.4 Anchors: `tamperlog.anchors` version 1

The header, then one anchor per line, an object with exactly the members:

| Member | Type |
|---|---|
| `v` | integer, MUST be 1 |
| `chain_id` | string |
| `row_id` | integer, 0 to 18446744073709551615 |
| `event_hash` | string |
| `key_epoch` | integer, 0 to 4294967295 |
| `anchored_at` | string (an event time; not checked) |

An anchor says: row `row_id` of chain `chain_id` was committed with this
`event_hash` and `key_epoch`. It holds no row count. Anchors are written to
storage that the database owner cannot rewrite.

## 7. Verification

Input: a chain id, a key set, a minimum epoch, a set of anchors, and the rows
in stored order. Output: one verdict.

### 7.1 Anchors

Keep only anchors whose `chain_id` equals the chain id. Index them by
`row_id`. Two anchors for the same `row_id` that differ in `event_hash` or
`key_epoch` conflict; conflicting anchors are an error and no verdict is
given. Equal duplicates are fine.

### 7.2 Minimum epoch

If the caller sets none: 1 when the key set holds at least one key, else 0.
So a keyed verifier rejects unkeyed rows unless told otherwise.

### 7.3 Rows

Keep `prev`, the last accepted row (none at the start). For each row `r`, run
these checks in this order. The first that fails ends verification with the
verdict shown; later rows are not read.

1. Every field follows section 2 (`row_id` >= 1, hashes 64 lowercase hex,
   `prev_hash` null or 64 lowercase hex, the text rules, the time rule).
   Otherwise `broken`, `invalid_record`.
2. `r.chain_id` equals the chain id. Otherwise `broken`, `chain_id_mismatch`.
3. If there is a `prev`:
   1. `r.row_id = prev.row_id + 1`, else `broken`, `seq_gap`, expected
      `prev.row_id + 1`.
   2. `r.prev_hash = prev.event_hash`, else `broken`, `prev_hash_mismatch`.
   3. `r.key_epoch >= prev.key_epoch`, else `broken`, `epoch_regression`.

   If there is none:
   1. `r.row_id = 1`, else `broken`, `seq_gap`, expected 1 (the oldest rows
      are gone).
   2. `r.prev_hash` is null, else `broken`, `genesis_has_prev`.
4. `r.key_epoch >= minimum epoch`, else `broken`, `epoch_below_minimum`.
5. `hex(SHA-256(r.payload_canonical)) = r.payload_hash`, else `broken`,
   `payload_hash_mismatch`.
6. If `r.key_epoch` is not 0 and the key set has no key for it:
   `key_epoch_unknown`, with the row and the epoch.
7. The event hash of section 4, computed from `r`'s fields with
   `r.key_epoch`, equals `r.event_hash`, else `broken`,
   `event_hash_mismatch`. A wrong key and an edited field look the same.
8. If an anchor names `r.row_id`, its `event_hash` and `key_epoch` equal
   `r`'s, else `broken`, `anchor_mismatch`.

Then `r` becomes `prev`. Compare hashes in constant time.

### 7.4 End of input

If every row passed: let `last` be `prev.row_id`, or 0 if there were no rows.
If any anchor has `row_id > last`, the verdict is `truncated`, naming the
anchor with the highest `row_id`. Otherwise the verdict is `ok`, with the
number of rows checked and `prev.event_hash` (null for no rows).

### 7.5 Verdicts

| Verdict | Meaning |
|---|---|
| `ok` | every row checked out and every anchor was found intact |
| `broken` | a row failed; `row_id` and `reason` say which and why |
| `truncated` | rows that an anchor names are missing from the end |
| `key_epoch_unknown` | a row uses an epoch the verifier has no key for |

Only `ok` means intact. A verifier that meets a verdict or reason it does not
know MUST treat it as a failure.

`reason` codes: `invalid_record`, `chain_id_mismatch`, `seq_gap`,
`genesis_has_prev`, `prev_hash_mismatch`, `payload_hash_mismatch`,
`event_hash_mismatch`, `epoch_regression`, `epoch_below_minimum`,
`anchor_mismatch`.

## 8. The `verify` command

```text
tamperlog verify --input <export> [--anchors <anchors>] [--key-env <VAR>]
                 [--chain <id>] [--min-epoch <n>] [--json]
```

Steps, in order. An input error stops with exit code 3.

1. Parse the arguments.
2. With `--key-env`, read the key spec (section 5) from that environment
   variable. A missing variable or a bad spec is an input error.
3. With `--anchors`, read the anchors file (6.1, 6.2, 6.4). Any problem is an
   input error.
4. Read the export header (6.2). Any problem is an input error.
5. With `--chain`, if it differs from the export's `chain_id`: `broken`,
   reason `chain_id_mismatch`, no `row_id`.
6. If the anchors file holds at least one anchor and none names the export's
   `chain_id`: `broken`, reason `no_anchor_for_chain`. The export may be of a
   different chain than the anchors were written for.
7. If anchors conflict (7.1): `broken`, reason `conflicting_anchors`.
8. Verify (7.2 to 7.4) with `--min-epoch` if given, reading record lines one
   at a time. A record line that fails 6.1 or 6.3 is an input error, unless
   a verdict was already reached on an earlier row.

### 8.1 Exit codes

| Code | Meaning |
|---|---|
| 0 | `ok` |
| 1 | `broken` or `truncated`: evidence of tampering |
| 2 | `key_epoch_unknown` |
| 3 | usage or input error |

### 8.2 `--json` output

One JSON object on standard output, always with:

- `result`: `ok`, `broken`, `truncated`, `key_epoch_unknown` or `error`;
- `exit_code`: as in 8.1;
- `chain_id`: the export's chain id, or null if the header was not read.

Plus, per result:

| `result` | Members |
|---|---|
| `ok` | `checked` (integer), `last_hash` (string or null) |
| `broken` | `reason`; `row_id` for row failures; `message` |
| `truncated` | `row_id` and `event_hash` of the anchor |
| `key_epoch_unknown` | `row_id`, `epoch` |
| `error` | `message` |

`message` is text for people and may change between versions; compare the
other members.

```json
{"result":"broken","exit_code":1,"chain_id":"payments","row_id":3,"reason":"payload_hash_mismatch","message":"payload hash mismatch"}
```

## 9. What verification cannot see

- Rows deleted from the end of a chain with no anchor past them.
- A chain rewritten by someone who holds its keys.
- A chain of epoch-0 rows rewritten by anyone, when the verifier accepts
  epoch 0.
- A chain deleted as a whole. Verify every chain your anchors name.
- Events that were never written.
