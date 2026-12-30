# guardia

[![CI](https://github.com/Federiqs/guardia/actions/workflows/ci.yml/badge.svg)](https://github.com/Federiqs/guardia/actions/workflows/ci.yml)

**A security checkup for your Mac, in plain language.**

guardia looks at a small set of things that often go wrong, explains each one
without alarm, and can fix some of them. It changes something only after you have
seen exactly what will change and said yes, and it keeps what it needs to put it
back.

**In italiano: [guida per chi non è del mestiere](docs/guida.it.md)** ·
[User guide](docs/guide.en.md) · [Threat model](docs/threat-model.md)

<p align="center">
  <img src="docs/images/results-en.png" width="49%" alt="Results: one program that starts by itself deserves a look, and five security settings that are on">
  <img src="docs/images/preview-en.png" width="49%" alt="Preview of a change, with what is there now, what will be there after, and the buttons to approve or refuse">
</p>

## What it is for

Security tools are mostly written for people who already know the subject. They
print long lists, or ask you to paste commands you cannot judge. guardia is for
everyone else: the person who wants to know whether their Mac is in reasonable
shape, and the friend or relative who helps them.

- **It explains.** What was found, why it matters, why it may be perfectly normal,
  and what you can do.
- **It asks.** One change at a time, with a preview. There is no "fix all" and no
  option to skip the question.
- **It can go back.** Each change is recorded before it is made.
- **It admits what it does not know.** If something could not be checked, the
  result says so instead of looking clean.
- **It stays on your Mac.** No network, no account, no telemetry, no administrator
  password.

## What it is not

**guardia is not an antivirus.** It does not look for viruses, does not watch your
Mac in the background and does not remove malware. If it finds nothing, that does
not mean the Mac is clean. Keep the protections that come with macOS turned on.

## What it checks

| Check | Can guardia fix it? |
|---|---|
| [`.env` files open to other accounts](docs/rules/env-permissions.md): they often hold passwords and access keys | yes |
| [SSH private keys not reserved to you](docs/rules/ssh-key-permissions.md) | yes |
| [Unusual programs that start by themselves](docs/rules/suspicious-autostart.md) | yes, for your account's entries |
| [FileVault](docs/rules/macos-filevault.md): is the disk encrypted? | shows the steps |
| [Firewall](docs/rules/macos-firewall.md) | shows the steps |
| [Gatekeeper](docs/rules/macos-gatekeeper.md): are downloaded apps checked? | shows the steps |
| [System Integrity Protection](docs/rules/macos-sip.md) | shows the steps |
| [Automatic updates](docs/rules/macos-auto-updates.md) | shows the steps |

## Install

guardia needs macOS 11 or later. There are no ready-made downloads yet, so you
build it on your Mac. You need [Rust](https://www.rust-lang.org/tools/install)
1.95 or later. Get a copy of this repository and build the app:

```
git clone https://github.com/Federiqs/guardia.git
cd guardia
packaging/build-app.sh
```

This creates `dist/Guardia.app`. Drag it to your Applications folder and open it
like any other app. The archive next to it also contains the command line.

To install only the command line:

```
cargo install --locked --path crates/guardia-cli
```

**To remove it**, delete the app (or run `cargo uninstall guardia-cli`). Before
deleting guardia's own folder, described below, undo the changes you do not want
to keep: without that folder they cannot be undone.

## Command line

```
guardia                  check this Mac (changes nothing)
guardia explain          list the rules; "guardia explain <rule>" explains one
guardia fix [id]         show each fix and ask before making it
guardia undo [id]        put back a change, after asking
guardia history          list the changes made
```

A fix looks like this:

```
* A settings file is open to other accounts  [Not urgent]
  /Users/anna/project/.env

  Files named .env often hold passwords or access keys used by programs. Other
  accounts on this computer can open this one too.
  ...
  Reserve this file to your account
    /Users/anna/project/.env
    Now:   open to other accounts: rw-r--r-- (644)
    After: only you: rw------- (600)

Make this change? [y/N]
```

`--lang it` or `--lang en` chooses the language.

### For scripts

`guardia scan --json` and `guardia history --json` print JSON. In a scan,
`complete` is `false` when something could not be checked.

| Exit code | Meaning |
|---|---|
| 0 | nothing to report, and everything could be checked |
| 1 | something to look at |
| 2 | error |
| 3 | nothing found, but the check is incomplete |

`fix` and `undo` work only in a terminal, with a person answering.

## What it reads and what it changes

- **Reads:** names and permissions of files in your home folder (never the content
  of `.env` files), the first 64 bytes of files in `.ssh` to recognise private
  keys, LaunchAgents and LaunchDaemons, and the status of the settings above.
- **Changes, only after you approve each one:** the permissions of a file, or a
  LaunchAgent of your own account, which is moved and not deleted.
- **Never:** asks for administrator rights, runs commands built from file names, or
  uses the network.

Before each change guardia writes a record in
`~/Library/Application Support/guardia`. Undo stops, without touching anything, if
the item was replaced, its permissions were changed or something else took its
place.

Results can contain file paths and the commands of programs that start by
themselves. Read them before sharing them.

## How it is built

| Folder | Content |
|---|---|
| `crates/guardia-core` | rules, the closed list of possible changes, journal and undo |
| `crates/guardia-cli` | command line |
| `crates/guardia-gui` | window |
| `packaging` | scripts for the app and for the license notices |

Written in Rust. Changes are typed actions, not shell commands. A file is checked
again through the same open handle used to change it, symbolic links are refused,
and nothing is ever overwritten. The reasons and the known limits are in the
[threat model](docs/threat-model.md).

## Status

Version 0.1.0, the first one. It was developed and tried on a Mac with Apple
silicon; the version for Intel compiles but has not been tried on one. Expect some
false alarms, and please report them.

Not there yet: ready-made signed downloads, a list of exceptions for findings you
consider fine, login items registered by apps, and scanning of downloaded files.

## Help and contribute

Reports of false alarms, and of sentences that are hard to understand, are as
valuable as code. See [CONTRIBUTING.md](CONTRIBUTING.md). For a security problem in
guardia itself, follow [SECURITY.md](SECURITY.md) and do not open a public issue.
Changes are listed in the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE). The app includes fonts and libraries with their own licenses:
`packaging/build-app.sh` collects them in `THIRD-PARTY-LICENSES.txt`, inside the app
and in the archive.
