# Changelog

## 2.1.0 — NixOS discovery

- Discover versioned Claude Desktop package directories in the Nix store and
  launcher links in common Nix profiles.
- Distinguish profile/PATH-linked outputs from potentially cached or inactive
  store copies.
- Follow application-resource symlinks into other Nix store outputs without
  invoking Nix or executing the application.
- Add `--nix-only` and `--nix-store` for focused scans and reproducible tests.
- Add simulated Nix store regression coverage; retain tests for the original
  archive scanner.

## 2.0.0 — static detection redesign

- Parse Electron ASAR indexes; inspect packed and unpacked payloads.
- Inspect known module and weaker API/feature identifiers and compute SHA-256
  fingerprints.
- Separate payload candidates, references, clean scoped results and incomplete
  scans.
- Add explicit paths, JSON, meaningful exit codes and error reporting.
- Avoid redundant broad filesystem walks and avoid executing Claude.
