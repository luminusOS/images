# Synthetic canonical hardware candidate

`candidate.tar` is a 10,240-byte synthetic fixture produced offline by the
hardware-support assembler followed by its packer. It contains no NVIDIA
hardware or software payloads: each of the seven inputs consists of its ASCII
filename repeated ten times. The manifest's producer and target are fictional.

The sources were read from hardware-support commit
`8f181177d76b2d6254eaead5ee730d2ab62c7d7d`, paths
`extensions/nvidia-open/bin/assemble-local-candidate.py` and
`extensions/nvidia-open/bin/pack-local-candidate.py`. Their SHA-256 values
independently matched the supplied evidence for `6dd677f`:

- assembler: `ce9f43d38d1e5bd4b56bdfb39c7eb443a1eec6584f5dc3b260b362c8e6b4eaf8`
- packer: `b7c49b40b4cc6d28ccd4a85faa2ca97a4dcf7a5769b33cea61e7065c648db66a`
- `candidate.json`: `0cea9f373fa63f0d0e27998225351dad309039af6e07d3979baa37c1896c91df`
- `candidate.tar`: `603646dfe5137536c8612496184ff237ceb2b214d3e66f2d83edfc5fdb09d71c`

The `6dd677f` Git object was not available locally, so its source identity was
not independently checked against that object. The source copies were hashed
against the independently read `8f18117` Git objects before use. The fixed
archive digest was also computed from a separate construction of the documented
USTAR layout before generating this file.

The fictional identities and payload construction are defined in
`tests/test_hardware_relay_archive.py` (`ArchiveTests.setUp`). To regenerate,
obtain the source files independently, verify the hashes above, create private
mode-0700 input and output directories, call `assemble(output, producer, target,
["NAME=PATH", ...])` with all seven generated inputs, then call
`pack(candidate, archive_path)`. Compare both reported digests and the SHA-256
of the archive before replacing the fixture. Never update a digest merely to
make a failing test pass.
