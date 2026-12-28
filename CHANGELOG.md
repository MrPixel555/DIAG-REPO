# Changelog

## 0.1.2

- Fixed the Windows artifact packaging step by copying README and LICENSE with explicit destinations.
- Added packaging preflight checks and archive verification.


## 0.1.1

- Removed unused time imports flagged by Clippy.
- Replaced manual inclusive-range checks with `RangeInclusive::contains`.
- Kept the diagnostic behavior read-only and build-independent.

## 0.1.0

- Initial read-only PE RSDS and PDB MSF identity diagnostic utility.
