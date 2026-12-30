# suspicious-autostart

**Programs that start by themselves and have something unusual.**

## What it checks

The property lists in `~/Library/LaunchAgents`, `/Library/LaunchAgents` and
`/Library/LaunchDaemons`.

| Sign | Label |
|---|---|
| Downloads something and runs it straight away | look at this soon |
| The command is encoded | look at this soon |
| The program is in a temporary or shared folder | worth fixing |
| The program is in a hidden folder not used by common tools | not urgent |
| The program no longer exists | not urgent |

## Why it may be normal

Developer tools, home-made scripts and leftovers of removed programs can look like
this. A finding means "find out what this is", not "this is harmful".

## The fix

Only for entries of your own account: the file is moved, unchanged, to guardia's
folder.

It takes effect at the next login. The program itself is not deleted or stopped.
Undo puts the file back, unless another one with the same name is now there.

Some programs recreate their entry when they start. In that case, change the
option in the program's own settings.

For entries that apply to every user, or files that are symbolic links, guardia
only shows information.

## Limits

- These are simple signs. Harmful programs can look perfectly normal here.
- Entries already turned off elsewhere (with `launchctl` or in System Settings) are
  still examined.
- Not covered: login items registered by apps, cron and shell profiles.
- The command is shown in the result. Some programs put passwords there, so check
  before sharing.
