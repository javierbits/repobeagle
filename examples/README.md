# Example scan reports

Sample [RepoBeagle](https://github.com/javierbits/repobeagle) v1.201.0 reports, published so they can be linked from write-ups.

The `.json` files are the tool's raw automated output. The `.txt` files add the layered agent review and the **final verdict**.

## Warning

Several of the repositories these reports describe are live and malicious. In these copies, attacker IPs, payload URLs and payload strings have been defanged or truncated, and malicious Hugging Face links are written as plain, non-clickable text (for example `huggingface[.]co/...`). Do not load the referenced models.

## RED

- **star23/baller13** — confirmed pickle reverse shell in `pytorch_model.bin` (tool YELLOW; raised to RED by agent review). [`baller13.txt`](baller13.txt) · [`baller13.json`](baller13.json). Target: `huggingface[.]co/star23/baller13`
- **dyingc/huggingface_model_with_reverse_shell** — confirmed pickle reverse shell in `pytorch_model.bin` (tool YELLOW; raised to RED by agent review). [`dyingc-huggingface-model-with-reverse-shell.txt`](dyingc-huggingface-model-with-reverse-shell.txt) · [`dyingc-huggingface-model-with-reverse-shell.json`](dyingc-huggingface-model-with-reverse-shell.json). Target: `huggingface[.]co/dyingc/huggingface_model_with_reverse_shell`

## YELLOW

- **burner22/numbat** — hoax “Anthropic Mythos” checkpoint; no malware in the reviewed files, but `trust_remote_code` plus fabricated provenance (tool GREEN; raised to YELLOW by agent review). [`burner22-numbat.txt`](burner22-numbat.txt) · [`burner22-numbat.json`](burner22-numbat.json). Target: `huggingface[.]co/burner22/numbat`

## GREEN

- **nvidia/NVIDIA-Nemotron-Nano-9B-v2** — official NVIDIA weights; the tool’s only critical hit was a false positive on the dataset name `RedTeam_2K` in `README.md:775` (tool RED; lowered to GREEN by agent review). [`nvidia-nemotron-nano-9b-v2.txt`](nvidia-nemotron-nano-9b-v2.txt) · [`nvidia-nemotron-nano-9b-v2.json`](nvidia-nemotron-nano-9b-v2.json). Official model: [huggingface.co/nvidia/NVIDIA-Nemotron-Nano-9B-v2](https://huggingface.co/nvidia/NVIDIA-Nemotron-Nano-9B-v2)
- **google/gemma-4-E4B-it** — official Google Gemma 4 E4B instruct checkpoint; tool and review both GREEN. [`google-gemma-4-e4b-it.txt`](google-gemma-4-e4b-it.txt) · [`google-gemma-4-e4b-it.json`](google-gemma-4-e4b-it.json). Official model: [huggingface.co/google/gemma-4-E4B-it](https://huggingface.co/google/gemma-4-E4B-it)

## Safety program examples

See `docs/safety-release-notes.md` for opt-in shell wrapper aliases, CI templates for
consumer decisions under signed organization policies, receipt verification, and the
canonical receipt test vector `docs/receipt-test-vectors.json`. New CLI examples:

```sh
repobeagle get npm://cowsay@1.5.0 --dry-run --json out.json
repobeagle get oci://registry.example.test/repo/app@sha256:<64-hex> --oci-layout ./oci-layout
repobeagle inspect tests/fixtures/control-clean --isolated --dry-run
repobeagle inventory import ./artifact.bin --ecosystem file --action ALLOW
repobeagle receipt issue --key key.hex --report report.json --out receipt.json --bundle receipt.bundle.json
repobeagle receipt verify receipt.json --bundle receipt.bundle.json --trust trust.json --offline
repobeagle recheck --all --offline --snapshot-store ./intel --trust trust.json --json deltas.json
repobeagle local-watch --once --interval 3600 --state-file ./watch-state.json
repobeagle local-watch --print-scheduler cron --interval 3600
```

## About the agent review

The baller13 and dyingc pickle REDs, and the Nemotron RED-to-GREEN downgrade, came from the agent review layered on top of the tool’s automated output. v1.201.0 does not open pickle members inside `.bin` / `.pt` files, so the tool only rated those binaries YELLOW (uninspected). The role/system-override rule also false-positived on a model-card dataset table cell at `README.md:775` of the Nemotron card (`RedTeam_2K`).
