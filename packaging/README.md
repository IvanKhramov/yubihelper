# Packaging and Code Signing

This directory contains ready-to-use package manager manifests for **Scoop**,
**Homebrew**, and **WinGet**. None of these installers modify `~/.ssh/config`.

## Scoop (Windows)

```powershell
scoop install https://raw.githubusercontent.com/IvanKhramov/yubihelper/main/packaging/scoop/yubihelper.json
```

To populate the release SHA-256 hash in a custom Scoop bucket, run Scoop's
`bin/checkver.ps1 -u` against `packaging/scoop/yubihelper.json`.

## Homebrew (macOS and Linux)

```sh
brew install --formula https://raw.githubusercontent.com/IvanKhramov/yubihelper/main/packaging/homebrew/yubihelper.rb
```

## WinGet (Windows)

Validate and submit `packaging/winget/IvanKhramov.yubihelper.yaml` (after
inserting the published `InstallerSha256` from `yubihelper-x86_64-windows.exe.sha256`):

```powershell
winget validate packaging\winget\IvanKhramov.yubihelper.yaml
```

## Optional CI Code Signing

`.github/workflows/ci.yml` signs release binaries automatically before
calculating `.sha256` checksums when the corresponding repository secrets are
configured:

- **Windows (Authenticode):** `WINDOWS_CERT_PFX_B64` (base64-encoded `.pfx`),
  `WINDOWS_CERT_PASSWORD`.
- **macOS (Developer ID + Notarization):** `APPLE_CERT_P12_B64` (base64 `.p12`),
  `APPLE_CERT_PASSWORD`, `APPLE_SIGNING_IDENTITY`, and optionally
  `APPLE_NOTARY_KEY_B64`, `APPLE_NOTARY_KEY_ID`, `APPLE_NOTARY_ISSUER`.
