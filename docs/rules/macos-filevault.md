# macos-filevault

**Whether the disk is encrypted with FileVault.**

- **How:** `/usr/bin/fdesetup status`.
- **On** only for the exact answer "FileVault is On." and **off** only for
  "FileVault is Off.". Anything else, including encryption in progress or waiting
  for a restart, is "could not tell".
- **Why it matters:** if the Mac is lost or stolen, encryption makes it much harder
  to read the files without the password.
- **Why it may be normal:** some people leave it off on purpose, for example on a
  desktop Mac that restarts unattended.
- **What to do:** System Settings > Privacy & Security > FileVault. Keep the
  recovery key somewhere safe away from the Mac: without the password and the key,
  the files cannot be recovered.
- **Limits:** external disks and backups are not checked.
