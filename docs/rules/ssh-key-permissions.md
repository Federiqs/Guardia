# ssh-key-permissions

**SSH private keys that are not reserved to you.**

## What it checks

Files in `~/.ssh` whose first line is that of a private key, when other accounts
have any permission on them. Only the first 64 bytes are read, and they are not
kept.

- Another account could reach the file: worth fixing.
- The folder keeps others out: not urgent, but `ssh` will probably refuse the key.

## Why it may be normal

It often happens after copying a key from a USB stick, an archive or another
computer.

## The fix

Removes access for other accounts, for example from `644` to `600`. Undo restores
the previous permissions, unless the file was replaced or its permissions changed
again. There is no automatic fix for files with an additional access list (ACL).

If the computer is shared and the key was open for a long time, consider creating
a new key: changing permissions does not help if someone already copied it.

## Limits

- Keys outside `~/.ssh` are not found, and neither are formats without the usual
  header, such as PuTTY keys.
- If `~/.ssh` is a symbolic link it is skipped, and the result says so. Single keys
  that are symbolic links are skipped without a notice.
- Whether a key has a passphrase is not checked.
