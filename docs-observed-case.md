# Observed diagnostic case (provided files)

The uploaded PE image and PDB were parsed independently using their on-disk formats.

- The PE RSDS record identifies `termsrv.pdb`, GUID `3F6A72F9-86C1-BDC4-CF4D-8DBF834FDABD`, Age `1`.
- The PDB MSF 7.00 information stream identifies the same GUID, Age `2`.
- Therefore the supplied PDB does not exactly match the supplied DLL. The mismatch is Age, not GUID.

These values are a record of one diagnostic sample only. They are not compiled into the program or used as compatibility rules.
