# macos-sip

**Whether System Integrity Protection is on.**

- **How:** `/usr/bin/csrutil status`. A custom configuration is "could not tell".
- **Why it matters:** it stops programs from changing the core parts of macOS.
- **Why it may be normal:** it can only be turned off on purpose, in recovery mode.
  Some developers do it.
- **What to do:** start the Mac in recovery mode, open Utilities > Terminal, type
  `csrutil enable` and restart.
