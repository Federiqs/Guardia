# macos-auto-updates

**Whether macOS installs updates by itself.**

- **How:** reads `com.apple.SoftwareUpdate.plist` in
  `/Library/Managed Preferences` (computers managed by an organisation) and
  `/Library/Preferences`.
- **Needs a look:** the automatic search, the security fixes or the system data
  files (used by the built-in malware protection) are turned off.
- **Partly on:** new macOS versions are not downloaded or installed by themselves
  ("not urgent").
- **Could not tell:** the values are missing. Their default depends on the macOS
  version, so guardia does not guess.
- **Why it may be normal:** you install updates yourself, or your workplace manages
  the Mac.
- **What to do:** System Settings > General > Software Update > (i) next to
  Automatic Updates.
- **Limits:** this is about the settings. It does not say whether an update is
  waiting to be installed, and it does not cover App Store apps.
  Settings that an organisation enforces with newer management methods may not be
  in the files guardia reads.
