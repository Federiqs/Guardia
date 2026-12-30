# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use **Security > Report a vulnerability** on
this repository's GitHub page (private vulnerability reporting).

Include what you did, what happened, the version (`guardia --version`) and the
operating system. Remove personal paths and names from the output. A harmless
way to reproduce the problem is enough.

This project is maintained by volunteers in their spare time, so no response
time is guaranteed.

## Supported versions

Only the latest version receives fixes.

## What counts

Especially useful reports:

- guardia changes something the user did not approve, or something different from
  the preview;
- undo restores the wrong thing or overwrites something;
- a file name, autostart entry or altered journal makes guardia act outside its
  limits, crash or show misleading text;
- a check says a protection is on when it is off.

Harmful programs that guardia does not detect are not vulnerabilities: it is not
an antivirus. The limits already known are in the
[threat model](docs/threat-model.md).
