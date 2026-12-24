# Cryptographic specification

This describes what the code does at the revision in the
[audit scope](audit-scope.md). It was written by reading the sources named in
each section. The ADRs explain why. The [threat model](../THREAT-MODEL.md)
lists what is not protected. If this page and the code disagree, the code is
the behavior and this page is wrong.

`‖` is concatenation. Hashes are BLAKE3-256 unless stated. AEAD is
XChaCha20-Poly1305 with a 32-byte key, 24-byte nonce and 16-byte tag. All keys,
nonces, seeds and salts come from the operating system generator.

## Identities

Source: `crates/crypto/src/key.rs`, `crates/crypto/src/signing.rs`.

| Form | Content |
|---|---|
| `scl-sk-<hex>` | v1 identity, a raw X25519 secret. Encryption only. |
| `scl-id-<hex>` | v2 identity, a 32-byte seed for both keys below. |
| `scl-pk-<hex>` | X25519 public key. |
| `scl-sig-<hex>` | Ed25519 public key. |

A v2 seed derives, with HKDF-SHA256, no salt and the seed as input:

- X25519 secret, info `scl-id-v2-enc`, 32 bytes
- Ed25519 seed, info `scl-id-v2-sig`, 32 bytes

A recipient id is the first 16 bytes of the hash of the X25519 public key, in
hex. It is a label. It does not authenticate a key.

## Key wrapping

Source: `crates/crypto/src/envelope.rs`. One construction wraps every data key
and every private-branch key.

1. Generate an ephemeral X25519 key pair.
2. `shared = X25519(ephemeral secret, recipient public)`.
3. `wrap key = HKDF-SHA256(salt = ephemeral public ‖ recipient public,
   input = shared, info = "scl-dek-wrap-v1")`, 32 bytes.
4. Encrypt the 32-byte key under the wrap key with a random nonce and no
   associated data.
5. Store `ephemeral public (32) ‖ nonce (24) ‖ ciphertext and tag (48)`
   with the recipient id.

Unwrapping does not reject low-order ephemeral keys. The source records that
decision. A wrap does not identify its sender.

## Encrypted content

| Object | Key | Associated data | Stored as |
|---|---|---|---|
| Committed secret | random per seal | secret name | fields of a Secret object |
| Transcript body | random per seal | session name | fields of a Transcript object |
| Protected file | random per seal | header, then path | header, then `nonce ‖ ciphertext` blob |
| Protected file, P33 to v0.14 | random per seal | `scl-path-v1` | `nonce ‖ ciphertext` blob |
| Protected file before P33 | from the plaintext | `scl-path-v1` | `nonce ‖ ciphertext` blob |
| Private-branch object | random per object | `scl-sealed-object-v1` | Sealed object |
| Private-branch index | branch key (KEK) | `scl-branch-index-v2`, zero byte, manifest core id | manifest `index_ct` |
| Private-branch index to v0.14 | branch key (KEK) | `scl-branch-index-v1` | manifest `index_ct` |

Secrets and transcripts use the same sealing function
(`seal` in `envelope.rs`).

The pre-P33 form derives its key and nonce with HKDF-SHA256 from the hash of the
plaintext, infos `scl-path-dek-v1` and `scl-path-nonce-v1`. The code still reads
it and no longer writes it for new seals. Protected files keep their wrapped
keys in the snapshot's protection policy, indexed by ciphertext id. The header
is `scl-path-v2`, a zero byte, a 32-bit big-endian length and the protection rule's
prefix. Its presence selects the form. See
[ADR-0078](../adr/0078-path-bound-files.md).

## Private branches

Source: `crates/crypto/src/private.rs`, `crates/repo/src/private.rs`.

Each commit, tree and blob is encoded, then sealed under its own random key. The
index maps each inner object id to its sealed object id and key, and names the
inner tip. It is encrypted under a random branch key, which is wrapped for each
recipient.

The branch ref points to a manifest holding the public base snapshot, the
previous manifest, anchors, the list of sealed object ids, the encrypted index
and the wrapped branch key. The manifest is not signed by itself. Its core id is
the id of the same manifest with an empty index. The index plaintext starts with
a 32-byte link, `keyed-BLAKE3(derive_key("src-control private branch link v1",
previous branch key), core id ‖ branch key)`, or zeros for a first version and
for signed bundles. Clients check the link of every version back to one they
trust. See [ADR-0079](../adr/0079-verified-private-branches.md). Readers check
that every opened object hashes to the inner id the index gave. An inner id
missing from the index is read as a public object.

Granting a recipient adds a wrap and encrypts the index again under the same
key. Revoking creates a new branch key, encrypts
the index again and wraps the key for the remaining recipients. Existing object
keys do not change.

## Signatures

Source: `crates/crypto/src/signing.rs`. All signatures are Ed25519 over
`domain ‖ 32-byte value`, verified with `verify_strict`.

| Domain | Signed value |
|---|---|
| `sc-snapshot-sig-v1` | snapshot id |
| `sc-transcript-sig-v1` | transcript id, including a drop tombstone |
| `sc-forge-refs-v1` | native forge update |
| `sc-forge-refs-v2` | native forge update bound to its publisher set |
| `sc-private-pull-v1` | private pull event |
| `sc-execution-v1` | sandbox execution record |

**Native forge update** (`bucket_transport/trust.rs`). The value is the hash of
`repository URL ‖ previous update id or 32 zero bytes ‖ state ‖ signer public
key`, plus the publisher set for v2. The publisher set is the hash of the sorted
public keys. The state is the hash of the default branch and every branch in
name order. Names carry an 8-byte little-endian length, and each branch name is
followed by its tip id.

**Private pull event** (`bucket_transport/review.rs`). The value is the hash of
the compact JSON array `[policy, journal name, previous manifest id or null,
event]`. Struct field order fixes the encoding. The check policy is not part of
the policy value. It is signed inside the opening event.

**Execution record** (`crates/cli/src/sandbox.rs`). The value is the hash of the
JSON record holding image, archive id, command, grants, timeout, batch, exit code
and output.

## Object ids

Source: `crates/core/src/object.rs`. An id is the hash of the canonical encoding.
The first byte is the kind: blob 0, tree 1, secret 3, snapshot 4, signature 5,
transcript 6, sealed 7, manifest 8. Kind 2 is retired and refused. Integers
are big-endian. Text and variable byte fields carry a 4-byte length. Blob and
sealed bodies run to the end of the object. Protection prefixes and their
recipients, manifest anchors and the closure are sorted before encoding. Tree
entries must have unique names in byte order, or decoding fails.

## Tokens and passwords

`sc serve` and `sc-forge` tokens are random. Only their hash is stored. Forge
passwords use Argon2id with a random 16-byte salt and the library's default
parameters, stored as a PHC string.

## Transport

`sc+https://` uses rustls. By default a client accepts a server's key on first
use and pins the SHA-256 of its public key info. A CA mode validates the
certificate chain and name instead. `ssh://` relies on the system `ssh`. Plain
HTTP gives no confidentiality. See the
[network section](../THREAT-MODEL.md#network-transport-sc-serve---http--schttps--ssh--adr-00220036004000410042)
of the threat model.

## Libraries

At v0.15.0 the lockfile pins chacha20poly1305 0.10.1, x25519-dalek 3.0.0,
ed25519-dalek 3.0.0, hkdf 0.12.4, sha2 0.10.9, blake3 1.8.9, argon2 0.6.0,
zeroize 1.9.2, rustls 0.23.49 and rcgen 0.14.12. The signed release inventories
list everything else.
