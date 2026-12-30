# Threat model

What can go wrong with guardia itself, what is done about it, and what is not
covered.

## What guardia protects

- The user's files and settings, from mistakes made by guardia.
- The user's understanding: the screen must say what is really there and what
  will really happen.

## Who might interfere

| Source | Trusted? |
|---|---|
| The person approving changes | yes |
| The operating system and its tools | yes |
| File names, folder structure, autostart entries | no: anyone or any program may have created them |
| guardia's journal | checked, see below |
| Another program running as the same user | cannot be stopped, see "Not covered" |

## Risks and measures

| Risk | Measure |
|---|---|
| A file name turns into a command | No shell. Fixes are a closed list of typed actions. System tools are called by absolute path, with fixed arguments and an empty environment |
| A name rewrites the screen or disguises itself | Control, invisible and text-direction characters are shown as codes, in text and in JSON |
| The file is swapped between scan and fix | Permissions: same device, inode, owner and mode, checked on the open file, and the change is made through that open file. Autostart files: same SHA-256, checked again after the move |
| A symbolic link leads elsewhere | Links are refused anywhere in the path when opening a file to change it; files with several names (hard links) have no automatic fix |
| Undo destroys newer data | Undo requires the state guardia left and never overwrites: moves fail if the destination exists |
| Interruption halfway | The journal is written to disk before the change and read back, and undo recognises whether the change happened |
| Damaged or altered journal | Checksum and strict format. Undo also checks each entry against fixed limits: only `.env` files or files in `.ssh`, only permission changes guardia could have made, only the user's autostart folder |
| Two copies of guardia at once | Lock file |
| Excess privileges | Never asks for administrator rights. It refuses to change anything when run as root |
| Malicious autostart file | Limits on size and on the work done to read it, bounds-checked parsing, damaged input is reported as unreadable |
| An answer given before the question | Whatever was typed before the question appears is discarded |
| Endless scan | Limits on depth, number of entries and time. Reaching one is declared in the result |
| Exposure of secrets | `.env` content is never read. For keys, only the first 64 bytes are read, and they are not kept. The output can include autostart commands, which sometimes contain secrets |
| False sense of security | Every result states that guardia is not an antivirus and lists what could not be checked |
| Compromised dependencies | `Cargo.lock` is versioned, CI runs `cargo deny`, CI actions are pinned by commit, networking libraries are forbidden |

## Not covered

- **A program already running as the same user.** It can change the same files,
  the journal and guardia itself. The checksum detects damage and casual edits; it
  is not a signature.
- **Autostart entries that look normal.** The checks look for a few unusual
  signs. A careful attacker avoids them.
- **Other ways to start automatically.** For example login items registered by
  apps, cron, shell profiles and browser extensions.
- **Access lists.** Their presence on a file is declared but not
  evaluated, and such a file has no automatic fix. On folders it is not declared.
- **Status reported by a compromised system.** guardia believes what the operating
  system answers.
- **Two replacements in the same instant.** If an autostart file is replaced between
  the check and the move, and another one then takes its place before guardia can
  put it back, the moved file stays in guardia's folder. It is not lost, but undo
  does not restore it.
