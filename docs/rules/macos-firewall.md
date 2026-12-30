# macos-firewall

**Whether the macOS firewall is on.**

- **How:** `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`.
  State 0 is off, 1 and 2 are on, anything else is "could not tell".
- **Why it matters:** it limits incoming connections, mostly useful on public
  networks.
- **Why it may be normal:** on many Macs it is off from the start, and a home
  router already gives some protection. For this reason it is "not urgent".
- **What to do:** System Settings > Network > Firewall.
- **Limits:** the rules for single apps and other firewall programs are not
  examined.
