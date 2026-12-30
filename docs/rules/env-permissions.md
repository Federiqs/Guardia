# env-permissions

**`.env` files that other accounts on the computer can open.**

## What it checks

Files named `.env` or `.env.something` in your home folder, down to eight levels
of folders. Only the name and permissions are looked at, never the content.
Samples (`.example`, `.sample`, `.template`, `.dist`) are ignored.

- Others can read it: not urgent.
- Others can also change it: worth fixing.
- A folder above it already keeps other accounts out: not reported.

## Why it may be normal

New files are usually created readable by everyone. If you are the only person
using the computer, the risk is low. A program running under another account, such
as a local web server, may need to read the file.

## The fix

Removes access for other accounts, for example from `rw-r--r-- (644)` to
`rw------- (600)`. The content does not change. Undo restores the previous
permissions, unless the file was replaced or its permissions changed again. Some
editors replace a file every time they save it: in that case undo stops, and you
can set the permissions yourself.

There is no automatic fix for files that belong to another account, have several
names (hard links), have special permission bits or an additional access list.

## Limits

- Not searched: `node_modules`, `.git`, `target`, `Library`, `.cache`, `.npm`,
  `.Trash`, Pictures, Music and Movies in the home folder, other disks, folders
  kept only in iCloud.
- Additional access lists (ACLs) are not evaluated or changed. A file that has one
  and otherwise looks closed is counted among those that could not be checked.
  Access lists on the folders above are not mentioned.
- `.env` files that are symbolic links are skipped without a notice.
- Secrets in files with other names are not found.
