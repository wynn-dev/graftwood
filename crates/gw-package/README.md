# `gw-package`

Pure-Rust library for creating and verifying Apple release containers and universal Mach-O binaries on any Linux (x86-64 and arm64) without Apple software, root privileges, or loopback mounts.

## Supported formats

- **ZIP** (`zip` module): macOS `ditto`-compatible ZIP archives with UTF-8 filenames, UNIX permissions, symlinks, ZIP64 support, and AppleDouble (`__MACOSX/._...`) extended attributes.
- **IPA** (`ipa` module): iOS `.ipa` packages (`Payload/<App>.app/...`) with strict bundle layout, `Info.plist`, executable, and Mach-O platform checks (rejects simulator slices).
- **PKG** (`pkg`, `xar`, `bom`, `cpio` modules): macOS flat component `.pkg` and distribution product `.pkg` archives containing a XAR container, Apple `BOMStore` Bill of Materials (`Bom`), `PackageInfo` (and optional `Distribution`), and gzip-compressed POSIX `odc` cpio `Payload` with AppleDouble `._` extended attributes.
- **DMG** (`dmg`, `gpt`, `hfsplus` modules): UDIF (`UDZO`, zlib-compressed) disk images containing a Protective MBR + GUID Partition Table (GPT) and a read-only contiguous **HFS+** volume (Technical Note TN1150). HFS+ was chosen because it is the simplest macOS-native filesystem that preserves symlinks, POSIX permissions, non-ASCII Unicode (UTF-16 NFD) names, nested frameworks, and extended attributes (via the HFS+ Attributes B-Tree) without requiring root or kernel mounting on Linux, and verifies cleanly with Apple's `hdiutil verify` and `hdiutil attach`.
- **Universal Mach-O binaries** (`macho` module): Join thin or universal Mach-O slices into deterministic fat binaries (`FAT_MAGIC` / `FAT_MAGIC_64`), inspect slices, and extract single architectures, while rejecting duplicate architectures, broken load commands, and incompatible device+simulator combinations.

## Signing plug-in hooks

`gw-package` intentionally leaves code signing to the signing layer and exposes explicit extension points:

- **DMG**: implement `DmgSigner` and pass it to `create_dmg_bytes` / `create_dmg_file`, or attach a signature to an existing unsigned DMG via `attach_dmg_signature` (writes the CodeSignature SuperBlob after the UDIF XML plist and updates `koly.code_signature_offset` / `koly.code_signature_length`).
- **PKG**: implement `PkgSigner` and pass it to `create_pkg_bytes` / `create_pkg_file` (reserves the XAR heap slot, writes `<signature>` + `<KeyInfo>` into the TOC, and signs the compressed TOC digest).

## Determinism and strictness

- All writers use a fixed default timestamp (`DEFAULT_TIMESTAMP = 2020-01-01T00:00:00Z`), lexicographically sorted paths and xattrs, and SHA-256-derived GPT/UDIF GUIDs so identical inputs produce identical bytes.
- Unsupported inputs (special files such as FIFOs/sockets/devices, non-UTF-8 paths, case-insensitive HFS+ filename collisions, simulator slices inside `.ipa`, unknown compression methods) always return an error, never a warning.

## Dependencies and licences

| Crate | Purpose | Licence |
|---|---|---|
| `crc32fast` | IEEE CRC32 for ZIP, GPT, UDIF `mish`/`koly` | MIT OR Apache-2.0 |
| `flate2` (pure-Rust `miniz_oxide` backend) | Deflate, zlib, and gzip compression | MIT OR Apache-2.0 |
| `sha1` | SHA-1 digests for XAR TOC and file checksums | MIT OR Apache-2.0 |
| `sha2` | SHA-256 digests for XAR checksums and deterministic GUIDs | MIT OR Apache-2.0 |
| `unicode-normalization` | HFS+ Unicode NFD decomposition | MIT OR Apache-2.0 |
| `xattr` | Reading and writing filesystem extended attributes | MIT OR Apache-2.0 |
| `tempfile` (dev-only) | Isolated temporary directories in tests | MIT OR Apache-2.0 |
