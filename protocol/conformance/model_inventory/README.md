# T06 synthetic model-inventory fixture

Tiny, complete, **non-executable, synthetic** Hugging Face-style repo tree
used to test model-manifest generators offline (implementation-plan task
**T06**: "derive a full model manifest from a pinned Hugging Face
revision"). Every byte under `fixtures/` is placeholder content — **no
real model, no downloads, no runtime code**.

> The two `*.safetensors.txt` shard stand-ins are expressly labeled
> **DO NOT LOAD**. They are plain text. Never pass them to a model
> loader, a safetensors parser, or an inference engine.

## Scope

This directory is **fixture data plus an integrity test only**. It
deliberately contains:

- no manifest generator, verifier, loader, or trusted-identity logic;
- no `ModelManifest` schema decision and no manifest identifier
  (canonical schemas belong to T04);
- nothing a production policy could mistake for a real artifact.

`expected_inventory.json` is **test expectation data**, not a manifest
schema: it documents relative paths, roles, byte sizes, Git blob ids
(`git_blob_sha1` = SHA-1 of `blob <len>\0<content>`), SHA-256 of every
content file, and the LFS pointer samples, so a manifest generator can
be checked against fully known inputs.

## Layout

```
protocol/conformance/model_inventory/
├── README.md
├── expected_inventory.json        # documented expected facts (not a manifest schema)
├── test_fixture_integrity.py      # stdlib unittest: bytes/metadata + pointer matching
└── fixtures/
    ├── hf_repo_tree/              # synthetic pinned "repo snapshot"
    │   ├── config.json                        # role: config
    │   ├── generation_config.json             # role: generation_config
    │   ├── tokenizer.json                     # role: tokenizer
    │   ├── tokenizer_config.json              # role: tokenizer_config
    │   ├── chat_template.jinja                # role: chat_template
    │   ├── model.safetensors.index.json       # role: weight_shard_index
    │   ├── model-00001-of-00002.safetensors.txt  # role: weight_shard (DO NOT LOAD)
    │   └── model-00002-of-00002.safetensors.txt  # role: weight_shard (DO NOT LOAD)
    └── lfs_pointers/              # Git LFS pointer samples, kept OUTSIDE the tree
        ├── model-00001-of-00002.safetensors.pointer
        └── model-00002-of-00002.safetensors.pointer
```

The synthetic pinned revision is `0000000000000000000000000000000000000000`
(all zeros — deliberately not a real commit) under repo id
`synthetic-fixtures/tiny-instruct`.

## Two identity schemes, as in the T06 manifest decision

- **Ordinary files** are addressed like Git blob objects:
  `git_blob_sha1` in `expected_inventory.json`.
- **Large shard content** is LFS-addressed by **SHA-256 + size**. The
  `.pointer` samples under `fixtures/lfs_pointers/` exercise that path:
  each declares `oid sha256:<sha256 of the shard .txt>` and
  `size <byte length of the shard .txt>`, so pointer matching can be
  tested without real LFS objects. Pointers are kept outside the repo
  tree so both representations can be enumerated independently.

## Planned negatives: change one file, check the digest

Each row is a single-file mutation (the test changes one byte in a temporary copy). The recorded `sha256` **and**
`git_blob_sha1` must no longer match — that mismatch is the signal a
manifest generator uses to reject the artifact. Sizes intentionally do
not change: byte length alone is not an integrity check.

| Mutated file | Acceptance case | Expected result |
| --- | --- | --- |
| `model-00002-of-00002.safetensors.txt` | M02 — different weight shard | SHA-256 (and LFS `oid`) mismatch → reject |
| `tokenizer.json` | M03 — changed tokenizer | SHA-256 + blob id mismatch → reject |
| `chat_template.jinja` | M04 — changed template | SHA-256 + blob id mismatch → reject |
| `generation_config.json` | M07 — change max_new_tokens from 8 to 9 | Changed digest. The protocol must reject or renegotiate before authorization |

## Running the integrity test

Standard library only; run on the designated test host:

```bash
cd protocol/conformance/model_inventory
python3 -m unittest test_fixture_integrity -v
# or from the repo root:
python3 -m unittest discover -s protocol/conformance/model_inventory -v
```

The test verifies: every documented file exists with its recorded byte
size, SHA-256 and Git blob id; the tree contains no undocumented files;
required roles are covered; shard stand-ins are UTF-8 text marked
DO NOT LOAD; the shard index's `weight_map` targets exist and
`metadata.total_size` equals the summed shard sizes; each LFS pointer's
`oid`/`size` matches its shard; and each planned negative changes both
digests.
