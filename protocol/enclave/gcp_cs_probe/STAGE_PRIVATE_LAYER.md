# Recreate the private worker dependency layer offline

`stage_private_layer.py` builds the dependency tree from the 19 pinned Python wheels, NVIDIA NVAT archive, and Ubuntu libseccomp package in the verified lock. It requires the directory to contain exactly those 21 regular files. It checks every SHA-256 before parsing any archive, uses no network access and runs no package installer or artifact code, then checks each reconstructed file against the lock before writing a new destination.

The tool reproduces 950 locked files and their staged modes. The cryptography wheel already contains the exact `RECORD` used in the layer. For the other wheels it regenerates the metadata created by the original `uv` installation. The cffi package's generated console script is not included, but its verified row remains in the generated `RECORD`. The Ubuntu `.deb` stores its data archive as zstd. Staging uses the host's existing `zstd` command to decompress bytes in memory. No packages are installed.

Run from a clean project tree that contains `protocol/` and the locked builder files. The destination must not exist.

```sh
python3 protocol/enclave/gcp_cs_probe/stage_private_layer.py --artifacts /path/to/locked-artifacts --destination /path/to/project/layer
```

To reproduce the release layer after staging, run the builder.

```sh
python3 protocol/enclave/gcp_cs_probe/build_private_layer.py /path/to/private-layer.tar --root /path/to/project --lock /path/to/project/protocol/enclave/gcp_cs_probe/build_private_layer.lock.json
```

The archive builder validates the staged file hashes and modes and hashes the allowlisted source files from the checked-out project at build time. A successful staging run alone does not prove the source tree or final release tar matches a particular revision. Compare the final tar's SHA-256 with the expected value.
