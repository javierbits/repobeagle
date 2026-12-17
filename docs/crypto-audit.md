# Receipt and signature review packet

Independent cryptographic review is pending. This packet describes the follow-up
implementation working tree after `5b8875b`; the source hashes below were re-verified after
the follow-up edits and must be recorded again once the follow-up commit is created.

## Scope and trust boundaries

* Start with `repobeagle/receipts.py`. Trace seed and public-key decoding, point recovery,
  scalar multiplication, deterministic signing, verification, key lookup, rotation,
  sanitization, receipt serialization and offline authorization. The private key and
  configured trust store are local trusted inputs. Treat bundle, report, signature,
  encoded key, policy, timestamps, artifact references and all incoming JSON as hostile.
* Follow `cmd_receipt` in `repobeagle/cli.py` through `acquisition_validation.py`,
  `contracts.py` and `acquire.py`. Check the distinction between manifest subject,
  aggregate raw blob inventory and the Git object ID. Offline signature verification
  alone does not read the quarantine store. A signer must control the report producer.
* Review `org_policy.py` and `intelligence.py` for key separation, signed-field
  coverage, freshness, downgrade, revocation and replay. Check each protocol's exact
  signed bytes and whether a signature from one can be accepted by another.
* The Ed25519 verifier requires canonical points in the nonidentity prime-order
  subgroup and S below the group order. Review strict acceptance differences against
  other libraries. Python big-integer signing is variable time. Assess side channels,
  seed retention, key permissions and migration to a maintained signing backend.
* JSON uses UTF-16 key ordering, UTF-8 output, safe integers, no floats and a nesting
  limit. Review duplicate keys across parsers, Unicode and surrogate errors, escape
  equivalence, sanitization collisions, recursion and resource exhaustion. This is a
  restricted profile. General RFC 8785 compatibility is outside the claim.

## Reproduction

Run from the checkout with Python 3.11+ and an independently installed cryptography
package. Check the differential case actually runs. No production key is needed.

```sh
python3 tests/test_release_assurance.py -v
python3 tests/test_receipts.py
python3 tests/test_org_policy.py
python3 tests/test_recheck.py
python3 tests/test_review_regressions_2.py
```

RFC 8032 section 7.1 tests 1 and 2 cover the empty message and byte 0x72.
The differential check uses cryptography for deterministic signing at three message
lengths. Negative cases include low-order keys, invalid points, S at the order,
changed messages and malformed canonical JSON. Extend with an independently sourced
corpus and mixed-order points. Return a signed scope statement, tool versions,
findings with reproductions, assessed impact, corrective patches and independent
retest results. Retain the high-assurance release hold until that process finishes.

## Snapshot SHA-256

```
c87d78b08bae9d5d40343c2217bb3425fc1e1aff288b81b2c9e028dbe6c32711  repobeagle/receipts.py
caf0a17c4c848e30fd8378ed08841af56966b85fb68531a596014af27beb9f8e  repobeagle/org_policy.py
8f9a1d3425c704de07be24c1ee00f91240940dc3ab097a1fc28dd30716b1d34f  repobeagle/intelligence.py
1ca336a5bb6b894d36d27b176fa80b6c6799a2f9e029f9f3dd20c2ba1e5ab51a  repobeagle/cli.py
3080d6506da40deb5fe22ea4f6f1c9dd214598f5b4c7c5df3e86655c3ee550fc  repobeagle/acquisition_validation.py
ce8c02a5724caabb7145252567a7c581f343263913232ef98f5545f954e6a15a  repobeagle/contracts.py
4db81505bda42648364e75fdb209d84b5174a1a5c7e00f8c2f88a9f3b54c912d  repobeagle/acquire.py
9693ba240a00301eac25f14f4a457705298fb08078949893709d40b1f00a6670  repobeagle/git_content.py
d84e9a4ba5305d19de24e90ede01407c90e3cd7392fa619e880ced1bf8c53063  tests/test_release_assurance.py
c6e55b0c6682a97b895b377e1a8e2179aaa5e592c5f8d5b16a3bf7d505c0605a  tests/test_receipts.py
 ```
