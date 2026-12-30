#!/bin/zsh
# Builds dist/Guardia.app and an archive with the app, the command line and the
# licenses. Changes nothing outside target/ and dist/.
#
#   packaging/build-app.sh              for this Mac
#   packaging/build-app.sh --universal  for Apple silicon and Intel
#
# Set GUARDIA_SIGN_IDENTITY to a "Developer ID Application" identity to sign for
# distribution. Without it the app is signed only for use on this Mac.
set -euo pipefail
cd "${0:A:h}/.."

export MACOSX_DEPLOYMENT_TARGET=11.0
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)

case "${1:-}" in
  "")          targets=("$(rustc -vV | sed -n 's/^host: //p')"); label=${targets[1]%%-*} ;;
  --universal) targets=(aarch64-apple-darwin x86_64-apple-darwin); label=universal ;;
  *)           print -u2 "usage: $0 [--universal]"; exit 2 ;;
esac

# Programs record the paths of their source files. Keep the name of whoever builds
# them out of what other people download.
export RUSTFLAGS="--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo --remap-path-prefix=$PWD=guardia --remap-path-prefix=$HOME=home"

for t in $targets; do
  cargo build --release --locked --target "$t" -p guardia-cli -p guardia-gui
done

name="guardia-$version-macos-$label"
work=target/package
rm -rf "$work" "dist/$name" "dist/$name.zip" "dist/$name.zip.sha256" dist/Guardia.app
app="dist/Guardia.app/Contents"
mkdir -p "$work/icon.iconset" "$app/MacOS" "$app/Resources" "dist/$name"

for program in guardia guardia-gui; do
  parts=()
  for t in $targets; do parts+=("target/$t/release/$program"); done
  lipo -create "${parts[@]}" -output "$work/$program"
done
cp "$work/guardia-gui" "$app/MacOS/guardia-gui"

# Icon: drawn by the program's own code, in the sizes macOS asks for.
for size in 16 32 128 256 512; do
  for scale in 1 2; do
    suffix=""; [[ $scale == 2 ]] && suffix="@2x"
    cargo run -q --locked -p guardia-gui --example icon -- \
      $((size * scale)) "$work/icon.iconset/icon_${size}x${size}${suffix}.png"
  done
done
iconutil -c icns "$work/icon.iconset" -o "$app/Resources/guardia.icns"

sed "s/@VERSION@/$version/g" packaging/Info.plist > "$app/Info.plist"
cp -R packaging/en.lproj packaging/it.lproj "$app/Resources/"
python3 packaging/licenses.py > "$work/THIRD-PARTY-LICENSES.txt"
cp LICENSE "$work/THIRD-PARTY-LICENSES.txt" "$app/Resources/"
plutil -lint -s "$app/Info.plist" "$app"/Resources/*.lproj/InfoPlist.strings

if [[ -n "${GUARDIA_SIGN_IDENTITY:-}" ]]; then
  sign=(codesign --force --options runtime --timestamp --sign "$GUARDIA_SIGN_IDENTITY")
else
  sign=(codesign --force --sign -)
fi
"${sign[@]}" --identifier io.github.federiqs.guardia.cli "$work/guardia"
"${sign[@]}" dist/Guardia.app
codesign --verify --strict dist/Guardia.app
for program in "$app/MacOS/guardia-gui" "$work/guardia"; do
  if grep -qaF "$HOME/" "$program"; then
    print -u2 "error: $program contains paths of this computer"; exit 1
  fi
done

cp -R dist/Guardia.app "$work/guardia" LICENSE README.md "$work/THIRD-PARTY-LICENSES.txt" "dist/$name/"
ditto -c -k --keepParent "dist/$name" "dist/$name.zip"
rm -rf "dist/$name"
(cd dist && shasum -a 256 "$name.zip" > "$name.zip.sha256")
print "dist/Guardia.app\ndist/$name.zip"
