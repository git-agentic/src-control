# Independent audit scope

Prepared for [#410](https://github.com/git-agentic/src-control/issues/410). No
independent audit has taken place. Reviews by the maintainers and their agents
are preparation and do not count as one. The production warning in
[SECURITY.md](../../SECURITY.md) stays until the maintainers accept an outside
report and its retest.

## Revision

Audit one signed release. Use v0.15.0 or later, which changes how
protected files and private branches are sealed. Name its tag and commit here
before the work starts. Pause changes to the areas below while it runs.

## Read first

1. [Threat model](../THREAT-MODEL.md), for the intended boundaries
2. [Cryptographic specification](crypto-spec.md), for constructions and formats
3. [Architecture](../../ARCHITECTURE.md) and the [decision records](../adr/README.md)
4. [Published advisories](https://github.com/git-agentic/src-control/security/advisories)

## Work packages

| Package | Question | Main sources |
|---|---|---|
| Protocol design | Do the constructions give the properties claimed, and is the accepted leakage stated correctly? | `docs/security/crypto-spec.md`, `docs/THREAT-MODEL.md` |
| Crypto code | Are keys, nonces, parsing, memory and errors handled correctly? | `crates/crypto`, `crates/tlsio`, `crates/core/src/object.rs` |
| Repository integration | Can plaintext or access escape through commits, merges, private branches, transcripts, exports or caches? | `crates/repo/src`, `crates/gitio` |
| Remotes and signed history | Can a remote, writer or revoked member roll back, redirect or bypass review? | `crates/repo/src/bucket_transport*`, `wire.rs`, `http_transport.rs`, `crates/objio` |
| Forge and agents | Do authentication, tenancy, branch protection and the sandbox hold? | `crates/forge`, `crates/cli/src/{forge,agent,sandbox}.rs` |
| Desktop | Can repository content or a piped report cross the renderer boundary? | `apps/desktop` |
| Retest | Is every accepted finding fixed at a named commit? | the fixes |

The first four packages decide whether production secrets are acceptable. Forge
and desktop can be a second stage.

## Known limits

An assessor should not spend time rediscovering these. Please say if one is
more serious than described.

- A clone's first use of a private branch relies on a person comparing its id.
- A writer can remove a protection rule. New files then follow the rule that remains.
- Files and private branches written up to v0.14 lack the path binding and
  version proof added after it, until they are sealed again or confirmed.
- The secret registry is not authenticated without `sc verify --require`.
- Private-branch names, sizes, recipient ids and the public base are visible.
- Review rules, thresholds and checks are enforced by clients. An enrolled
  publisher can push directly.
- Revocation and rotation do not erase old ciphertext.

[ROADMAP.md](../../ROADMAP.md#deferred) tracks the first and third.

## Requirements

- Name the people doing the work and disclose conflicts of interest.
- State coverage and effort for each package.
- Include a retest and permission to publish the report.
- Deliver findings through a [private report](../../SECURITY.md#reporting-a-vulnerability),
  never a public issue.

The [firm shortlist](../research/cryptography-audit-options.md) covers bidders
and a funded route.

## Closing the gate

1. The maintainer agrees scope, revision and reviewers with the assessor.
2. Findings and decisions are recorded in draft security advisories.
3. A human other than the author reviews each fix, and the assessor retests it.
4. The maintainer accepts the report, writes down support limits and only then
   changes the production warning.
