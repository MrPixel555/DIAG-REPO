# rdpmulti-diagnostics 0.1.1

A read-only Windows diagnostic utility that compares the CodeView RSDS identity embedded in a PE image with the identity stored in a PDB MSF 7.00 file.

## What it checks

- PE signature, machine architecture, optional-header format, and debug directory.
- RSDS PDB name, GUID, and Age from the PE image.
- MSF 7.00 superblock, stream directory, and PDB information stream (stream 1).
- Exact PDB filename, GUID, and Age match.

It does not assume a Windows build number, DLL version, fixed RVA, or hard-coded PDB GUID/Age.

## Read-only scope

This companion utility is diagnostic-only. It does not modify `termsrv.dll`, any other Windows system file, Windows services, registry keys, user accounts, firewall rules, scheduled tasks, or RDP configuration. It does not apply patches and does not change Windows multi-session behavior. It creates only its own text report.

## Run

Double-click `rdpmulti-diagnostics.exe`. It does not create a console window. It writes a report to:

`%LOCALAPPDATA%\rdpmulti-diagnostics\report.txt`

A Windows message box shows whether the identity matched and where the report was saved.

Optional positional arguments:

```text
rdpmulti-diagnostics.exe [path-to-dll] [path-to-pdb] [path-to-report]
```

Defaults:

- DLL: `%WINDIR%\System32\termsrv.dll`
- PDB: `%PROGRAMDATA%\rdpmulti\sym\<PDB basename from RSDS>`
- Report: `%LOCALAPPDATA%\rdpmulti-diagnostics\report.txt`

No administrator privileges are required for normal read-only inspection, provided the selected files are readable.

## Build on GitHub

The included GitHub Actions workflow runs on `workflow_dispatch` and pushes to `main` or `master`. It checks formatting, Clippy, tests, builds the Windows x64 executable, and uploads a ZIP plus SHA-256 manifest as an artifact.

## Result interpretation

A PDB is considered matching only when all three conditions are true:

- PDB filename matches the PE RSDS basename (case-insensitive).
- PDB GUID matches the PE RSDS GUID.
- PDB Age matches the PE RSDS Age.

A mismatch is diagnostic only. The utility does not attempt to find or patch around an incompatible PDB.
