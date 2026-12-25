# Safetensors payload inspection

Design memo and first implementation, December 2026. Based on a review of the
safetensors format, the Trail of Bits audit, recent model-supply-chain papers, and
brainstorm sessions with GPT-6.3-Astra (Codex), Claude Opus 5.6, and Grok 4.7.

## What is actually possible

A safetensors payload is inert bytes interpreted by a header. Nothing in the
format executes code, so a malicious payload needs one of four things to matter:

| Class | Example | Static detectability |
|---|---|---|
| Concealed content | ELF, pickle, archive, script or long text inside tensor bytes, byte lanes or mantissa bits | High for validated structure, low for encrypted/matched-distribution embedding |
| Numerical sabotage | NaN/Inf, NaN payloads, bad quant scales, BOOL values outside 0/1 | High |
| Loader-boundary substitution | Valid metadata paired with different bytes, swapped shard, duplicate tensor name | High with a trusted digest or manifest; near zero without |
| Behavioral backdoor | Sparse weight edit or poisoned LoRA that changes outputs only on a trigger | Not decidable from weights; a trusted baseline shows *change*, not *malice* |

The header contract is already enforced in `modelmeta.py` / `rules/agent.py`:
bounded header, strict JSON, no duplicate keys, known dtypes, byte-aligned spans,
contiguous non-overlapping offsets, exact payload coverage, metadata and tensor-name
injection checks, shard-index reconciliation, and `auto_map` detection.

## What was added

`repobeagle/weightpayload.py` reads bounded, deterministic payload windows and never
loads or executes the model. Default budget is 8 MiB per file
(`BEAGLE_MODEL_PAYLOAD_MAX_BYTES`; `full` or a negative value reads every byte, `0`
disables). Large files get a deterministic head/middle/tail sample per tensor plus
a bounded auxiliary polyglot-tail read (up to 1,024 head bytes plus 65,557 tail
bytes, 66,581 bytes total before central-directory/provenance reads);
small files are read completely. Coverage and an optional
full-pass tensor manifest digest are reported as `safetensors-payload` info.

Rules (all under the existing `safetensors-` prefix):

| Rule | Severity | Signal |
|---|---|---|
| `safetensors-payload-executable` | high | Validated ELF, PE, Mach-O or WebAssembly header in payload bytes, lanes or bit planes |
| `safetensors-payload-pickle` | critical | Validated pickle stream reaching STOP with call opcodes and a dangerous global (`os`, `subprocess`, `builtins`, `importlib`, ...) |
| `safetensors-payload-serialized` | medium | Validated pickle stream with call opcodes but no dangerous global |
| `safetensors-payload-archive` | high | Validated ZIP local header, gzip/XZ/Zstandard/7-Zip stream, PDF (with xref/EOF corroboration), PNG, or SQLite |
| `safetensors-payload-script` | high | Shell/script command text, shebang, or command recovered from a byte lane or low bit plane |
| `safetensors-payload-text` | medium (low for U8/I8) | Long printable run (>=64 bytes) or base64-like run (>=128 bytes) in weights |
| `safetensors-payload-blob` | high | 4 KiB block with coarse exponent entropy >= 5.0 bits and >=15% of values with \|w\| >= 128 (F16: >=4.0 and >=12%); entropy is over the 7-bit coarse exponent for BF16/F32/F64 and the 5-bit exponent for F16 |
| `safetensors-polyglot` | high | File tail is also a ZIP (EOCD plus central-directory signature), PDF header, or valid TAR header |
| `safetensors-payload-unreferenced` | high | Payload bytes exist but the header declares no tensors |
| `safetensors-payload-layout` | info | Tensor ranges are not a contiguous partition; payload inspected as bounded raw bytes |
| `safetensors-payload-budget` | info | Candidate validation, pickle or decompression budget exhausted |
| `safetensors-payload-unavailable` | medium | A payload read failed |
| `safetensors-weight-nonfinite` | medium | NaN/Inf in a float tensor (negative-Inf-only `*mask*` tensors exempt) |
| `safetensors-nan-payload` | medium/high | >=16 distinct NaN mantissa patterns (high if they decode to script text) |
| `safetensors-invalid-bool` | medium | BOOL byte outside `{0, 1}` |
| `safetensors-quant-scale` | medium | Scale-like tensor holds a finite non-positive value |
| `safetensors-source-changed` | high | File identity or size changed during inspection |

Other mechanics:

- **Byte lanes** (`buf[i::width]` for 16/32/64-bit floats) and **low mantissa
  planes**: take the least-significant byte of each element (`buf[0::width]`),
  reconstruct bit planes 0-1 at all 8 phases and both bit orders, and run the same
  validators; also scan byte-wise bit plane 0 across every byte. A payload written
  into the low mantissa bit of successive elements (or naively across bytes) is
  recovered rather than only measured. Lanes containing exponent bits keep
  signature and script matching but disable long-text/base64 heuristics
  (`F16` and `BF16` have no text-heuristic lanes; `F32` lanes 2 and above and
  `F64` lane 6 and above are disabled), because positive exponent/sign bytes
  can form ordinary printable runs and F16/BF16 mantissa bytes cluster tightly
  in normalised weights; lower mantissa lanes retain text heuristics. Raw
  F16/BF16 printable runs are split
  by element phase relative to the tensor's alignment origin and suppressed
  when the high-byte phase has fewer than 8 distinct values, while real
  prose/base64 remains diverse in both phases and is still reported. Long
  printable/base64 runs whose adjacent byte differences are at least 90%
  nonnegative or nonpositive are rejected as smooth numerical ramps.
- **Signature validation**, never bare magic: ELF class/data/version and header
  sizes; PE machine and optional-header magic; ZIP local-header lengths; gzip
  parses optional header fields (FEXTRA/FNAME/FCOMMENT/FHCRC) under an explicit
  header-length cap, starts its bounded raw-deflate slice at the deflate data,
  verifies the 8-byte trailer CRC/ISIZE from the full buffer at EOF, and
  requires decoded progress (at least 64 bytes) before an input-limited
  gzip/XZ stream emits an archive finding; a deflate-complete stream with a
  bad or missing trailer withholds the validated archive finding but still
  scans its decoded prefix for nested signatures/scripts; XZ header CRC;
  Mach-O fat headers parse and validate every slice range and reject overlaps
  before walking any thin command table, with a file-wide Mach-O load-command
  budget that records exhaustion; pickle
  opcode grammar via `pickletools.genops` (never unpickled); gzip output is scanned
  again at depth 1.
- **Single-pass reads**: each selected interval is read once; the same bytes feed
  continuous raw content scanning (1 MiB + 4 KiB forward validation range,
  1 MiB + 8 KiB retained carry, across chunks and tensor
  boundaries), per-tensor numerical interpretation, byte lanes, bit planes and
  hashing. `bytes_read` counts actual payload reads; `aux_bytes` counts the
  1,024-byte head plus 65,557-byte polyglot tail, central-directory validation
  and extent probes.
  Every read goes through one accounting helper that records returned bytes
  immediately and flags short or failed reads; auxiliary failures set the status
  and prevent completion and manifests. Short shebangs and commands are matched
  independently of the long-text floor.
- **Pickle validation** uses a fail-closed typed stack/memo walk over
  `pickletools.genops`: protocol placement, marks, tuple/dict/list/set/bytes
  types, memo indexes, FRAME bounds (including a legal unframed STOP after a
  complete frame), container mutations, hashability of dict/set members,
  primitive/buffer/function/class capability requirements and terminal stack
  depth are validated; globals are classified once on exact semantic identifiers
  and sanitized only for display. Critical is reserved for a structurally valid
  dangerous global invoked by REDUCE/INST/OBJ with arguments; NEWOBJ/NEWOBJ_EX
  and zero-argument dangerous-class INST/OBJ allocation is medium unless a
  specific class allocation independently establishes dangerous behavior.
  Tuple cardinality, element kinds (distinguishing int/float/bool/none/str/
  bytes/sequence/dict) and nested sequence element kinds are preserved in the
  abstract stack; mutable lists use shared identity records so memoized and
  duplicated references resolve their current cardinality/kinds after
  mutation. Known callable signatures (minimum/maximum positional arity plus
  provably incompatible known argument kinds, nested argument-vector members
  and empty vectors) downgrade impossible invocations to invalid medium
  serialized evidence, terminating reachability so a subsequent unreachable
  dangerous call cannot become critical. Corrected signatures include
  three-argument `builtins.eval`/`exec` (string/bytes/bytearray/buffer source),
  float-compatible `builtins.abs`, unbounded `os.fdopen` mode/buffering,
  three-argument `os.dup2`, file-descriptor-capable first arguments for
  `os.chmod`/`os.chown`/`os.lchown`/`os.execve`, four-argument
  `socket.fromfd`, global-derived values (`GLOBAL`/`STACK_GLOBAL`, for example
  `signal.SIGKILL`, `sys.argv`, `os.sep`) treated as unknown kinds in typed
  arguments and sequence tails, non-empty str/bytes argument vectors for
  `os.execv/execve/execvp/execvpe` and
  `os.spawnv/spawnve/spawnvp/spawnvpe`, three-argument `os.spawnl*`,
  integer-only `os.kill` (rejecting `None`/float/str), `os.open`/`os.putenv`
  minimums, and safe-callable signatures such as `builtins.len` (sized
  objects, rejecting `None`) so impossible safe calls also block unreachable
  tails. REDUCE constructor calls require mandatory arguments; zero-argument
  allocation medium treatment applies only to INST/OBJ/NEWOBJ/NEWOBJ_EX
  allocation semantics. This is callable-specific semantic validation on top of
  structural pickle validation, not proof of execution. Invalid,
  ambiguous or opaque streams downgrade to medium; protocol-0 globals and
  standalone INST streams go through the same validation. Known types are
  preserved for oversized strings and read-only buffers; `bytearray`, tuples
  containing mutable members and dict/set keys are checked for hashability;
  opaque values used as callables/classes downgrade to ambiguous. Callable
  capability is separate from dangerousness: known non-callable constants
  (for example `subprocess.PIPE`) invalidate an invocation, unresolved globals
  downgrade to ambiguous, and exact OS callables replace prefix matching.
  `POP` may remove a MARK while operand-consuming opcodes still reject it;
  recognized call evidence before an unsupported operation is preserved as a
  medium finding. Parsed candidates report consumed boundaries: only
  successfully validated streams reserve ownership intervals; rejected or
  incomplete candidates do not suppress independent protocol-0 candidates.
  Protocol-0 discovery covers the supported exact module identifiers including
  dotted modules (`urllib.request`, `http.client`). INST mark
  discovery tries a bounded set of preceding marks with explicit distance/count
  limits and requires the interpreter to parse an INST at the matched position. Input exhaustion is structural: the bounded reader tracks
  short fixed reads and unterminated line reads, and opcode budgets/caps are
  checked before requesting the next opcode. Analysis stops at the first
  irreversible invalidity; a file-wide opcode budget and per-candidate op cap
  bound work, and independent validation budgets do not suppress unrelated
  signature families.
- **Candidate budgets** (per window and file-wide) bound validation, pickle and
  decompression work; exhaustion is reported once as `safetensors-payload-budget`
  and recorded in `detector_limits`; budget notices use canonical
  stream-independent evidence and `detector_limits` are sorted before return.
  Findings are ordered within a rule by `(severity, detail)`, and capped
  retention keeps the top six by the same key, so retained evidence and overflow
  counts are independent of detector/stream encounter order for distinct
  evidence keys; exact duplicate evidence after the seen-key cap can still
  increment overflow counts. Once pickle
  candidates are exhausted, later matches are skipped without constructing
  evidence. Exhausted validation budgets
  do not stop independent pickle candidates. Truncated pickle input, gzip/XZ
  input/output ceilings, Zstandard block caps and too-short bit-plane sources
  are recorded explicitly. Omitted lanes shorter than 16 bytes, bit-plane
  sources below 128 elements/bytes, and reconstruction phases shorter than 16
  bytes are recorded as detector limits rather than silently skipped. Signature
  lookahead uses a bounded 1 MiB + 4 KiB forward range with a 1 MiB + 8 KiB retained carry; candidates near a non-final
  window edge are deferred without charging budgets, completed candidates are
  owned by absolute offset per stream and not recharged on subsequent chunks,
  and pickle ownership intervals persist across carry windows (pruned and merged
  for binary-search lookup). Validators distinguish required-input limits
  explicitly: ELF/PE/SQLite/Mach-O/7-Zip/Zstandard window limits, caps for
  oversized 7-Zip ranges (including the 32-byte header), Mach-O slices, ELF
  program headers, Zstandard prospective block ends, and inconclusive ZIP local
  entries are recorded without relying on finding retention or firing for fully
  validated short candidates. Lookahead covers the maximum accepted range for
  each format (ELF up to 1 MiB + 4 KiB, PE up to 64 KiB + 4 KiB, 7-Zip/Mach-O/
  ZIP/Zstandard up to 1 MiB + 4 KiB); fields available before a length cap
  (ELF class/version, 7-Zip version, Zstandard reserved bit) are rejected
  conclusively without a truncation limit. Inspected-byte coverage is tracked
  incrementally rather than as an unbounded interval set. Partial-plan windows
  allocate whole aligned elements from the beginning and preserve the aligned
  tail endpoint, so total bytes never exceed the budget and no complete element
  is cut off; budget-driven termination is treated as a final window. For
  partial sparse files the budget is allocated over eligible allocated extents
  (not logical holes), trimming each extent to its inward-aligned usable span
  relative to the original tensor's alignment origin before eligibility and
  allocation (`align_start`); aligned capacity is allocated first, boundary
  fragments outside complete elements are retained as raw-only extents for raw
  signature inspection within remaining budget, and full allocated coverage
  (aligned plus boundary fragments) is used when the budget covers the extents.
- **Sparse/header-only files**: the remote fetch path registers the identity of
  every sparse header-only placeholder (`fetch.is_header_only`, keyed by
  dev/ino/size/mtime/ctime, with a read-only xattr hint and a durable sidecar
  marker for cross-process scans without xattr support). Sidecar writes use an
  exclusive no-follow temporary file, regular-file checks, fsync and atomic
  replace, so a stale sidecar never blocks re-expansion; reads are bounded and
  malformed or oversized markers are treated as absent. Marker lookup never
  removes stale metadata (so ctime is not perturbed) and guards missing xattr
  APIs. Markers are hints only: before skipping, the scanner requires
  affirmative evidence
  (partial allocation, no allocated extents beyond the header/padding block,
  and zero probes of all allocated payload-prefix bytes), falls back to bounded
  inspection when extent maps are unavailable, the payload is fully allocated,
  or extra allocated regions exist, and preserves accumulated detector limits
  on every return path. An in-place materialization with restored timestamps is
  therefore inspected.
  Local sparse files use `SEEK_DATA`/`SEEK_HOLE` extents converted to
  payload-relative coordinates; validated tensor descriptors are preserved and
  their ranges intersected with allocated extents. Numerical ranges align inward
  only at discontinuities relative to the tensor's original element boundary,
  while contiguous chunks carry incomplete elements in pending state and raw
  scanning keeps the full allocated range, so NaN/Inf, BOOL, scales, exponent,
  lane and bit-plane detectors run at the correct phase across chunk boundaries.
  Holes are omitted and recorded; incomplete numerical partial elements are
  omitted from numerical detectors but their allocated boundary bytes are
  retained for raw inspection. Unsupported extent
  maps, extent-limit exhaustion and probe failures are recorded in
  `detector_limits` and prevent `complete`/manifest claims. A matching marker on
  a fully allocated small placeholder is still inspected but flagged
  `placeholder provenance unverified`, preventing `complete` and any manifest
  over synthetic zeros. If neither xattr nor sidecar durable provenance can be
  recorded (sidecar writes require a complete write, fsync and close), sparse
  expansion and provenance are prepared on a temporary sibling and the original
  header-only file is replaced only after durable provenance exists; failures
  remove the temporary and preserve the original, so a later scan cannot
  mistake synthetic zeros for a complete model. Underflowing pickle call
  opcodes without established operands do not create medium serialized
  findings. Early unmaterialized returns still run the final source-identity
  check.
- **Source identity**: `read_safetensors` captures `(dev, ino, size, mtime_ns,
  ctime_ns)` from the descriptor and compares it with path/descriptor identity;
  the payload scanner rejects a same-size replacement between header parsing and
  payload open, and re-checks identity after scanning. Header and payload opens
  use nonblocking regular-file descriptors so a FIFO replacement cannot block.
  Any mismatch, short read or I/O failure sets status `changed`/`unavailable`
  and prevents completion or a manifest.
- **Complete vs detector-complete**: `complete` means every payload byte was read
  once, hashed, and the source was unchanged, structurally valid and free of
  read errors; `detector_complete` additionally requires no lane, bit-plane,
  candidate, pickle-opcode, pickle-input, decompression, extent-map or tensor-cap
  limit. `bytes_read` and `aux_bytes` are reported separately;
  `safetensors-payload` info renders the limits. Polyglot-tail inspection and
  final source-identity verification run once per materialized file (including
  empty inspection plans), not per tensor.

## Why exponent fields, not LSB entropy

Measured on real weights:

| Sample | Exponent entropy | `|w| >= 128` fraction | Findings |
|---|---:|---:|---:|
| `hf-internal-testing/tiny-random-gpt2` F32, 448 KiB, 64 tensors | ~2.5 bits | 0 | 0 |
| `openai-community/gpt2` F32 sample, 4 MiB | ~2.5 bits | 0 | 0 |
| `HuggingFaceTB/SmolLM2-135M` BF16 samples, 2 MiB and 8 MiB | 2.6-2.8 bits | 0 | 0 |
| Uniform random bytes (4 KiB) | ~7 bits | ~47.7% | — |
| 4 KiB random blob injected into F32 tensor | ~6.0 bits | ~25-48% | 1 |

F32/BF16 low mantissa bits are already near-uniform (F32 bit-0 entropy ~0.99), so
"high LSB entropy" is not a usable rule and would false-positive on healthy models.
Encrypted or compressed bytes, however, are implausible as floats: their exponent
bytes are nearly uniform and many decode as huge values. The two-signal test keeps
constant masks out (high huge fraction, low entropy).

## False-positive controls

- Structure-validated signatures only; a bare 2- or 4-byte magic is ignored.
  ELF requires the full class-specific header, `e_version == 1`, class-consistent
  sizes and in-bounds program headers; PE searches bounded DOS headers for a
  matching non-overlapping MZ/e_lfanew backlink and requires machine/optional-
  header compatibility (PowerPC FP `0x1F1`, not `0x1F2`), 1-96 sections,
  declared optional-header size and a fitting section table; Mach-O walks every
  load command with architecture-specific alignment (4-byte 32-bit, 8-byte
  64-bit), corrected recognized-command minimum sizes (including LC_REQ_DYLD
  identifiers such as LC_MAIN, LC_VERSION_MIN_MACOSX, LC_DYLD_ENVIRONMENT,
  LC_NOTE and LC_FILESET_ENTRY), a command-count cap limit, and segment
  section-table bounds, and validates fat slice alignment, ranges, non-overlap
  and each slice's full thin header/command table; ZIP
  reconciles EOCD entry counts, every central entry, local flags/CRCs/sizes,
  signed or unsigned data descriptors, non-overlapping local ranges and
  nonnegative prefixes within an entry work budget (cap exhaustion recorded
  immediately; zero-size local descriptors return inconclusive and record a
  detector limitation until central validation); 7-Zip validates the
  start-header CRC and complete next-header CRC/range; SQLite validates page size, versions, payload
  fractions, schema format, encoding, reserved bytes and first-page availability;
  XZ uses an explicit 16 MiB decoder memory limit and requires decoded progress
  or EOF; Zstandard validates the frame descriptor, two-byte FCS bias,
  checksum-field availability and block progression/data bounds.
- No statistical rule can emit critical; critical is reserved for a validated
  dangerous pickle (and existing header invariants).
- Long printable/base64 findings require byte diversity and reject periodic runs,
  so constant float tensors (including F64 values whose eight representation
  bytes are all printable) do not fire even when split at non-element chunk
  boundaries. Long text maintains logical run state (original offset, dtype via
  binary-searched segment starts, total length, full diversity set, bounded
  evidence, incremental periodicity state for periods 1-16 over rolling history)
  across chunks and tensor boundaries, preserves every trailing printable
  fragment including short suffixes, finalizes each physical run at a
  discontinuity or EOF, emits each run once, and attributes U8/I8/BOOL as low
  and floats as medium. Base64 runs have independent streaming state so later
  sequences are not lost after long periodic prefixes. Commands, shebangs and
  script-extension URLs are matched independently of text diversity and of the
  printable-run floor. Script matches ending at a non-final window edge are
  deferred until following context arrives; anchored `sh -c` alternatives are
  recognized after nonprintable bytes inside a buffer and skipped at artificial
  carry boundaries (case-insensitively) while iteration continues to later
  matches. Pipe-to-shell (`| sh`) requires eight preceding printable command
  bytes so uniform lane bytes cannot manufacture a match by chance. Script
  matching uses only direct regex families; matches are
  deferred until up to 1,024 bytes of competing-alternative lookahead and 32
  bytes of following evidence context are available (or the final window).
  Ownership persists the absolute consumed end per family so rolling carry that
  drops a competing match's beginning cannot rediscover an interior command;
  variable-length components (whitespace gaps, interpreter versions, PowerShell
  flags, import modules) are explicitly bounded, documenting a detection
  ceiling for longer gaps. For disjoint sampling intervals, preceding and
  following physical bytes are read as bounded context: anchored shell commands
  at an artificial sample start preceded by a printable byte are suppressed,
  and word-boundary matches ending at an artificial sample end are suppressed
  unless the following physical byte establishes a non-word boundary.
- Quantized/packed types (`I8`, `U8`, `I32`, GPTQ/AWQ storage) skip exponent tests;
  `BOOL` gets the 0/1 contract; FP8 uses per-encoding NaN/Inf tables.
- Only negative-Inf-only `*mask*` tensors are exempt (attention masks legitimately
  store `-inf`); NaN or positive Inf in a mask is still flagged.
- Bit-plane work is bounded (128 KiB of source bytes per file, 8 KiB per tensor
  split evenly between element-wise and byte-wise reconstruction; eligibility
  requires at least 128 source elements/bytes; shorter eligible sources are
  recorded as detector limits) and lane work is
  bounded to 32 KiB per window; byte-lane scanning carries up to 32 KiB of
  per-lane context across adjacent source windows with absolute lane offsets and
  per-lane ownership state (seen sets, pickle intervals and script frontiers are
  independent per lane/tensor and discarded on finalization), finalizing only
  at a genuine discontinuity or tensor end (including exact multiples of
  `LANE_SOURCE_BYTES`). Lane signatures are validated against available bytes
  and retried when incomplete near an artificial window edge; finalization uses
  the absolute end of the previously processed lane so already validated or
  rejected candidates are not recharged, while deferred candidates are
  validated once. Physical lane boundary context (preceding raw block and up to
  32 following lane bytes at the tensor stride) is read through the accounted
  auxiliary reader and passed to script matching/finalization, so sampled lane
  endpoints match complete lane inspection; context probe failures propagate as
  auxiliary read errors. Preceding context is preserved across the initial
  window and finalization uses the stored physical endpoint/following context.
  Validation outcomes and limits are collected locally per candidate; explicit
  outcomes distinguish valid, conclusively rejected (including semantic pickle
  rejection and decoder-format/integrity errors), needs-input, output-limited
  and resource-limited states. Incomplete lane candidates (partial pickle
  streams without STOP and gzip/XZ streams without EOF) are tracked as pending
  and retried without committing provisional truncation limits or decompression
  findings, while terminal outcomes are remembered immediately and charged once.
  Pending retries skip candidate admission budgets and use independent per-lane
  ownership; if carry eviction abandons a pending candidate, the corresponding
  detector limit (pickle/gzip/xz/ELF/generic validation window) is committed.
  Genuine decoder output ceilings are terminal, emit findings/limits once and
  are not retried as missing input. Decoders also distinguish a real end of
  available data from their 64 KiB input slice: when the buffer continues past
  the slice and the decoder consumed it without EOF or error, the result is
  terminal input-limited, so intact incompressible gzip/XZ archives over 64 KiB
  still emit the archive finding, nested signature/script findings from the
  decoded prefix, and the input limit. XZ candidate lookahead is 65,537 bytes
  so a candidate exactly 65,536 bytes before a non-final raw window end is
  deferred rather than validated against only its 64 KiB decoder slice; gzip
  uses the full 1 MiB + 4 KiB lookahead because optional headers and the 64 KiB
  slice can both precede the window end, with optional header length capped so
  header plus slice fits inside that range.
  Byte-lane eviction applies the same
  terminal input-limited treatment when a gzip/XZ candidate is about to be
  evicted from carry, so intact lane archives over the lane buffer are still
  reported and their decoded prefix is scanned. When lane carry trimming is
  about to evict an incomplete pickle candidate, the candidate is resolved as
  terminal (its truncation limit is committed) and its frontier is
  released while later events are still in the buffer, so a decoy cannot hide
  a complete binary or protocol-0 pickle from the same or following windows.
  Recognized call evidence from the evicted incomplete pickle is reported as
  medium serialized rather than discarded. Short/incomplete headers and streams that
  actually end record input limits without emitting archive findings, including
  at finalization.
  Textual INST candidates track each possible mark start independently so a
  speculative mark's rejection cannot cancel a viable incomplete attempt; an
  incomplete earlier pickle candidate blocks later embedded pickle events until
  ownership is resolved or the candidate is abandoned. When lane carry
  trimming is about to evict an incomplete pickle candidate, the candidate is
  resolved as terminal (its truncation limit is committed) and its frontier is
  released while later events are still in the buffer, so a decoy cannot hide
  a complete binary or protocol-0 pickle from the same or following windows. Effective lane
  validation range is bounded by the retained carry plus incoming window;
  candidates needing more forward bytes than the carry are retried until
  completion or recorded truncation limits. Every truncation is recorded in
  `detector_limits`.
- Byte and candidate budgets, not wall-clock timers, keep results deterministic.

## Integration

`check_safetensors` in `repobeagle/rules/agent.py` calls
`inspect_safetensors_payload` after the header checks and emits each issue plus one
`safetensors-payload` coverage finding. `tests/test_weightpayload.py` covers clean
F16/F32/BF16/F64 weights, constant tensors, ELF/PE/ZIP/gzip/XZ/pickle/script
content, byte-lane and element/byte LSB embedding, exponent blobs, NaN payloads,
BOOL/scales, genuine ZIP polyglots, chunk and tensor boundaries, candidate and
detector limits, deterministic extent maps, read accounting/fault injection,
same-size source replacement, invalid descriptors, manifest invariance, pickle
soundness, dtype severity, and verdict-level integration.

## Still open

- **Trusted tensor manifests / reference diff.** A full pass computes a per-file
  tensor manifest digest (stable under tensor reordering within a file; not across
  resharding) only when the header descriptors, shapes, dtype spans, uniqueness
  and coverage are all valid and the source is unchanged. Comparing against a
  pinned manifest is the strongest defense against PoisonGPT-style edits and
  swapped shards, and is the next feature.
- **Cross-shard duplicate tensor names** and index/header bijection (currently only
  unmapped/missing tensors are reported).
- **LoRA structural checks** (paired A/B, rank consistency, undeclared full modules).
- **Quantization profiles** (GPTQ/AWQ scale shapes and zero-point ranges).
- **Behavioral backdoors** and adaptive/matched-distribution steganography remain
  out of scope for a static gate; they need a reference or runtime evaluation.

## References

- Trail of Bits, *EleutherAI / Hugging Face Safetensors Library Security Assessment* (2023): TOB-SFTN-1 appended data/polyglots, TOB-SFTN-2 size overflow, TOB-SFTN-7 JSON parser differentials, TOB-SFTN-8 conversion RCE, TOB-SFTN-10 exceptional values.
- Gilkarov & Dubin, *Model X-Ray: Detection of Hidden Malware in AI Model Weights using Few Shot Learning* (arXiv 2409.19310).
- Keys, *Hidden in Plain Weights: Steganographic Attacks on the ML Model Supply Chain* (Zenodo 21193303, 2026).
- Siboni, *From Data to Malware: A Taxonomy of Code Injection Vectors in AI Models and an Evaluation of Detection Methods* (2026).
- Digregorio et al., *On the (In)Security of Loading Machine Learning Models* (arXiv 2509.06703).
- Liu et al., *Beyond Pickle-Free: Loading-Boundary Failures in Safetensors* (CCS 2026 poster).
- Tanveer, *Weight-Space Backdoors in Open-Weight LLMs* (arXiv 2611.28543).
- Honyal et al., *Weights Aren't Enough: Weight-Space LoRA Backdoor Detection Measures Training Distribution, Not Backdoors* (arXiv 2612.28778).
- PEFTGuard (arXiv 2411.17453), PickleBall (arXiv 2508.15987), *The Art of Hide and Seek* (arXiv 2508.19774), ConfigScan (arXiv 2505.01067), ModelShield (arXiv 2611.08745), CDR/MTD (arXiv 2503.01758).
- Tools reviewed: `assay`, `weightlock-go`, ModelAudit, Socair, ModelScan, Fickling.
