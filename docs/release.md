# Preparing a release

For maintainers.

1. Update the version in `Cargo.toml` and `CHANGELOG.md`, and run the checks listed in
   [CONTRIBUTING.md](../CONTRIBUTING.md).
2. Build for both processors, signing with a Developer ID (it needs an Apple
   Developer account):

   ```
   rustup target add aarch64-apple-darwin x86_64-apple-darwin
   GUARDIA_SIGN_IDENTITY="Developer ID Application: ..." packaging/build-app.sh --universal
   ```

3. Have Apple notarize the archive in `dist` with `xcrun notarytool submit --wait`,
   attach the result to the app with `xcrun stapler staple dist/Guardia.app`, then
   create the archive and its checksum again from the stapled app.
4. On another Mac, download the archive with a browser and check that it opens
   normally.
5. Publish the archive together with its `.sha256` file.

Without steps 2 and 3 macOS blocks the downloaded app. In that case publish only the
source code: **never tell people to turn off Gatekeeper or to bypass its warning.**
