# ADR-0071 — Native forge publisher rotation

Accepted for [P53](https://github.com/git-agentic/src-control/issues/483).
Extends [ADR-0070](0070-trusted-forge-history.md).

A retired publisher may have signed the current pin. Simply deleting that
key would break verification. Keeping it on the active list would let it
authorize new updates. Instead, sign the same branch map at a new pin
using a member of the replacement set. An operator can do this after
losing the previous signing key.

## Transition

Pause writers and bring clients to the same independently confirmed pin.
The publishing client verifies the old record and exact remote map, writes
an immutable successor with the same map digest and swaps the manifest
under its current tag. Only the attestation pointer changes. A competing
write fails the swap. Each peer must supply the old pin, independently
confirmed successor ID and complete new set. It verifies both signatures,
the direct link, identical state digests and continuity to the remote head.
The peer saves the transition pin. A later fetch can advance from there.

Both paths replace the local pin and publisher list in one durable write
under the existing profile lock. The remote and local writes cannot be
atomic together. After a lost acknowledgement or failed local save,
compare the reported IDs out of band and use the peer procedure if the
change landed. Never authorize a key from server data alone.

## Encoding and boundaries

Keep the SCWT manifest. After rotation each update contains the original
96 bytes of parent, state and signer, then a 32-byte BLAKE3 digest of the
sorted concatenation of distinct raw publisher keys, followed by a 64-byte
Ed25519 signature. Sign the BLAKE3 digest of the exact URL followed by
these 128 bytes under the `sc-forge-refs-v2` domain. Mark the local pin
line with `v2 ` so older readers fail closed. Unrotated repositories
continue using the original 160-byte records. Fresh enrollment verifies
the supplied pin and keys against the actual record format.

A client accepts only its configured policy from its saved pin onward.
Explicit backup recovery also requires that policy. Retain the old policy
and pin separately for historical inspection. Earlier signatures and object
IDs remain unchanged. The forge learns the publisher-set digest and sees
signers as they publish. A stale client can be shown a fork under an old
policy. Rotation provides no global freshness or token revocation.
See [operations](../FORGE-OPERATIONS.md#rotate-native-publishers).
