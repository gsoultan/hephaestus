# Bundle format, version 1

Status: **frozen**. Engines from v0.2 onwards read version 1 bundles. A
change that a reader must understand needs a new version, and readers keep
reading version 1. `bundle/testdata/v1.bundle` and the index golden tests
enforce this in CI.

A bundle is how a server ships a policy, and the indexes it needs, to
engines. The engine verifies the signature and compiles the contents. It
never needs the private key.

## Envelope

A bundle file is a UTF-8 JSON object:

```json
{
  "format": 1,
  "key_id": "A6EHv_POEL4",
  "payload": "<base64>",
  "signature": "<base64>"
}
```

| field | meaning |
|---|---|
| `format` | Always `1` for this version. Readers reject other values. |
| `key_id` | Unpadded base64url of the first 8 bytes of the signing public key. A hint for choosing a key. It is not signed, so it must not be trusted. |
| `payload` | Standard base64 (with padding) of the payload bytes. |
| `signature` | Standard base64 of the Ed25519 signature of the payload bytes (the decoded bytes, not the base64 text). |

The reader verifies the signature against each trusted public key and fails
if none matches.

## Payload

The payload is a JSON object. Unknown fields at any level are an error. A
reader that ignored a field could miss one that tightens the policy.

| field | type | meaning |
|---|---|---|
| `version` | string | The bundle's version, such as a commit hash or revision number. Engines report it in every result trace. |
| `created` | RFC 3339 time | When the bundle was built. |
| `policy` | object | A policy document (see [Policies](#policies)). |
| `edm` | array, optional | Exact data match indexes: `{"data": <base64>, "min_columns": int?, "window": int?}`. |
| `fingerprints` | array, optional | Fingerprint indexes: `{"data": <base64>, "min_matches": int?}`. |

Each index becomes one detector, `edm.<index name>` or
`fingerprint.<index name>`, which the policy can select and write rules for
like any other detector. A zero or missing option means the default:
`min_columns` 2, `window` 400 bytes, `min_matches` 3.

### Policies

The policy object is the JSON policy format defined by `policy.Policy`,
version 1:

- `version`, `name`
- `detectors.enable` and `detectors.disable`
- `min_confidence`, `default_action`
- `rules`, where each rule has `id`, `description`, `action` and `mask`, and
  a `when` condition with `detectors`, `channels`, `destinations`,
  `min_confidence` and `min_count`

Unknown fields are an error.

## Exact data match index (`HEDM`, version 1)

All integers are little-endian `uint64` unless stated. A string is a
`uint64` length followed by that many bytes.

```
"HEDM"  version=1
name: string        key: string        rows        max_words
columns: count, then per column { name: string, kind: string, primary: 0|1 }
entries: count, then per entry { hash, ref }        sorted by hash
prefilter: count, then per value { uint32 }         sorted, unique
```

- **Normalization** by column kind:
  - `digits` keeps only ASCII digits.
  - `email` trims spaces and lower-cases.
  - `token` trims spaces.
  - `text` lower-cases letters and digits (Unicode), and turns every run of
    other characters into a single space.

  Values shorter than 3 bytes after normalization are not indexed.
- **hash** is the first 8 bytes, big-endian, of
  `HMAC-SHA256(key, kind || 0x00 || normalized value)`.
- **ref** is `row << 8 | column index`.
- **prefilter** is the top 32 bits of FNV-1a-64 over
  `key || kind || 0x00 || normalized value`.

## Fingerprint index (`HEFP`, version 1)

```
"HEFP"  version=1
name: string   mode: string ("prose" | "code")   k   w   key: string
documents: count, then per document { name: string, fingerprint count }
entries: count, then per entry { hash: uint64, document: uint32 }   sorted by hash
```

- **Tokens.**
  - In `prose` mode, tokens are runs of Unicode letters, digits and `_`,
    lower-cased.
  - In `code` mode, tokens are the same, without lower-casing, and every
    other non-space character is a token on its own.
  - A token hash is FNV-1a-64 over its UTF-8 bytes, seeded with FNV-1a-64
    of the key.
- **Shingle hash.** Start at the FNV-64 offset basis. For each of the `k`
  token hashes `t`: `h = (h ^ t) * FNV prime`, then `h ^= h >> 29`.
- **Winnowing.** In each window of `w` consecutive shingle hashes, keep the
  rightmost minimum. Record a position once, even if it is the minimum of
  several windows.

## Security notes

- An index's key ships inside the index. Anyone with the index can test
  guesses against it, and low-entropy EDM columns (such as 9-digit numbers)
  can be enumerated. Ship indexes only to engines you trust with that data,
  inside signed bundles, over an encrypted channel.
- Bundles are signed, not encrypted.
