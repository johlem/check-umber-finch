# check-umber-finch

A read-only, offline scanner for known Umber Finch indicators in Claude Desktop
on Linux, including NixOS. It does not launch Claude, contact Anthropic, decrypt
or execute a payload, modify installed files, or attempt to disable device checks.

## Quick start

Requirements: Bash and Python 3 (standard library only). No root privileges,
Node.js, npm, or ASAR extraction tool are required.

```sh
git clone https://github.com/johlem/check-umber-finch.git
cd check-umber-finch
./check-umber-finch.sh
```

If you downloaded the script separately and it isn't executable, run
`bash check-umber-finch.sh` or `chmod +x check-umber-finch.sh`.

### NixOS

Unlike Debian/Ubuntu, NixOS commonly places programs in versioned directories
under `/nix/store`. The scanner looks for Claude Desktop package names in the
store, follows known launcher/profile paths, and inspects linked application
resource directories in the store. To restrict automatic discovery to Nix:

```sh
./check-umber-finch.sh --nix-only
```

Look for lines starting with `[NIX]`:

- **profile/PATH-linked**: a known launcher or desktop entry resolves to that
  package. This is evidence of a linked installation, not proof it is running.
- **store-only; may be cached or inactive**: a matching package exists in the
  store but is not identified by the inspected profile/launcher links. Older
  generations or cached installations may still contain the module.

A positive result from an old store copy does not establish that the currently
used version contains or runs Umber Finch. To check a specific package, use its
actual path (discover possible packages first):

```sh
find /nix/store -maxdepth 1 -type d -iname '*claude*desktop*' -print
./check-umber-finch.sh --path /nix/store/<actual-package-directory>
```

Replace the placeholder path above with the directory printed on your system.
If you are using an alternative Nix store, specify it with `--nix-store PATH`.

### Other Linux installations

Automatic mode checks the Debian package registry when available and searches
common Claude-named installation directories. It does not scan the whole
filesystem or your chat history.

To inspect one known application directory or ASAR directly:

```sh
./check-umber-finch.sh --path /usr/lib/claude-desktop
./check-umber-finch.sh --path /usr/lib/claude-desktop/resources/app.asar
```

Repeat `--path` for several locations. Providing a path replaces automatic
discovery. An unextracted AppImage or installer is reported as incomplete;
provide its already-extracted application resources rather than executing it
for the scanner.

## Options

| Option | Meaning |
| --- | --- |
| `--path PATH` | Scan only the selected directory, archive or payload file; repeatable. |
| `--nix-only` | Restrict automatic discovery to the Nix store and known profiles. |
| `--nix-store PATH` | Alternate store root (default `/nix/store`). |
| `--json` | Emit structured results, including paths, fingerprints, errors and coverage. |
| `--version` | Print scanner version. |
| `--help` | Display CLI usage. |

JSON is useful for automation:

```sh
./check-umber-finch.sh --nix-only --json
```

## Results and exit codes

| Exit | Result | Interpretation |
| --- | --- | --- |
| 0 | `NO_KNOWN_INDICATORS` | At least one suitable archive/code file was inspected and no known indicators/errors were found. |
| 1 | `PAYLOAD_DETECTED` | A nonempty named payload candidate or a published SHA-256 fingerprint was found. |
| 2 | `INDICATORS_DETECTED` | Identifier(s) found, but no verified payload candidate. |
| 3 | `INCONCLUSIVE` | No suitable files, an incomplete scan without positive evidence, or missing Python. |
| 64 | CLI usage error | Invalid command-line arguments. |

A positive result takes precedence over scan errors. Check the
`scan_incomplete` field or warning lines as well as the exit code.
A filename-based match is a candidate, not a cryptographic identity check.
Only an exact published SHA-256 match confirms that specific known artifact.
A negative scan does not prove system-wide absence or absence of other telemetry.

## How detection works

1. Discover Claude Desktop packages, launcher-linked installations and selected
   Nix store outputs (or use explicit paths).
2. Inspect standalone binaries and Electron ASAR archives. Parse the ASAR file
   index and validate boundaries before reading a named embedded payload. Inspect
   unpacked members without extracting the archive.
3. Compute SHA-256 for identified payloads, and inspect same-size candidates for
   the published fingerprint even if the filename changed.
4. Scan application archives and JavaScript/native code for known signatures
   using bounded, overlapping reads.
5. Present payloads, references, scan errors and coverage separately. Deduplicate
   overlapping paths and avoid arbitrary directory symlinks.

### Known signatures

| Identifier | Interpretation |
| --- | --- |
| `umber-finch.bin` | Known payload filename |
| `umber-finch`, `umberFinch` | Module identifiers |
| `sendUmberFinch`, `umberFinchAsk`, `umberFinchStep` | Reported implementation identifiers |
| `device_check_token`, `4002574122` | Weaker/shared indicators; alone do not prove Umber Finch is present |

Known published fingerprint: Windows Claude Desktop 19.39161.4 payload,
191,337 bytes, SHA-256:

```text
141b6234bb2e3268fba32ae5892e7c3b7ad53dddcb2d2e624c09720002818429
```

The Windows-origin fingerprint is a reference artifact, not proof that all
Linux packages or other versions use an identical payload. Unknown hashes do
not disprove the presence of a different version.

## Privacy and limitations

- The scanner is local and read-only; it does not collect or transmit account
  data, perform live network analysis, or inspect Claude's runtime.
- An archived or cached copy may be inactive. A static scan cannot establish
  whether a device check has ever executed, sent data, or is enabled remotely.
- Unknown, renamed, compressed, or obfuscated future implementations can be missed.
- Automatic discovery is targeted, not exhaustive: use an explicit `--path`
  for nonstandard installation names, custom profiles or other package layouts.
- Files and directories that are inaccessible, malformed or unsupported are
  reported when encountered. Arbitrary external directory symlinks are not
  traversed; selected Nix application-resource links are followed locally.
- Packed installers, including unextracted AppImages, are not unpacked by the
  scanner. Presence of an installer alone does not establish installation.
- Nix profile-linked status is only a discovery heuristic. It is not proof of
  execution or origin, and multiple store generations may be present.
- Files may change during scanning. Re-run after updates; use the results as
  inventory evidence, not a comprehensive security audit.
- This tool does not verify package publisher authenticity or support Windows
  and macOS installation discovery.

## Tests

Run regression tests locally:

```sh
bash -n check-umber-finch.sh
python3 tests/test_checker.py
```

The tests generate synthetic ASAR archives and a temporary Nix store; they do
not need Claude, Nix, internet access, or privileged permissions. They cover
standalone and embedded payloads, digest calculation, unpacked resources,
signature boundaries, weak references, malformed/truncated archives, missing
files, duplicate paths, Nix profile-linked and cached copies, resource symlinks,
and CLI exclusion. No real Claude installation has been used for verification.

## Research and attribution

This independent scanner uses published indicators and the known SHA-256
fingerprint reported by the LiteLoaderCC researchers:

- [LiteLoaderCC repository](https://github.com/LiteLoaderCC/LiteloaderCC)
- [Umber Finch static investigation](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/lab/reports/umber-finch-re/README.md)
- [Device-check research conclusions](https://github.com/LiteLoaderCC/LiteloaderCC/blob/main/docs/device-check-umber-finch-conclusions.md)

The code here is an independent detector, not a fork of those research tools.
No upstream binaries, account data or decryption keys are bundled.

See [CHANGELOG.md](CHANGELOG.md) for version history.
