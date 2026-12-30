# macos-gatekeeper

**Whether macOS checks downloaded apps before they first run.**

- **How:** `/usr/sbin/spctl --status`. Only "assessments enabled" and
  "assessments disabled" are recognised.
- **Why it matters:** without it, macOS does not warn about apps from unknown
  sources.
- **Why it may be normal:** someone may have turned it off to install an unsigned
  program, and not turned it back on.
- **What to do:** System Settings > Privacy & Security > Security.
- **Limits:** exceptions given to single apps are not listed.
