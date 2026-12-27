#!/usr/bin/env bash
# On Linux: signs what build.sh made, breaks copies of it, and checks that `gw verify` tells them
# apart. The results go to a new folder, for check.sh on a Mac.
#   samples.sh BUILT OUT [NOTARIZED.app]
# The third argument is any app that Apple has notarized. Its ticket is removed and stapled again.
set -euo pipefail
gw=${GW:-gw} built=$1 out=$2 notarized=${3:-}
mkdir "$out" "$out/good" "$out/bad"
keys=$(mktemp -d)
trap 'rm -rf "$keys"' EXIT
export GW_CERTIFICATE_PASSWORD=sample

# Certificates of our own: a root, and one signer with an RSA and one with an elliptic curve key.
new() { openssl req -newkey "$1" ${2:+-pkeyopt "$2"} -nodes -subj "$3" -keyout "$keys/key" "${@:4}" 2>/dev/null; }
new rsa:2048 "" "/CN=Sample Root" -x509 -days 30 -addext keyUsage=critical,keyCertSign -out "$keys/root.pem"
mv "$keys/key" "$keys/root.key"
printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=critical,codeSigning\n' >"$keys/ext"
for kind in rsa ec; do
  if [ $kind = rsa ]; then new rsa:2048 "" "/CN=Sample Signer" -out "$keys/csr"
  else new ec ec_paramgen_curve:prime256v1 "/CN=Sample Signer" -out "$keys/csr"; fi
  openssl x509 -req -in "$keys/csr" -CA "$keys/root.pem" -CAkey "$keys/root.key" -CAcreateserial -days 20 \
    -extfile "$keys/ext" -out "$keys/cert.pem" 2>/dev/null
  openssl pkcs12 -export -inkey "$keys/key" -in "$keys/cert.pem" -certfile "$keys/root.pem" \
    -passout env:GW_CERTIFICATE_PASSWORD -out "$keys/$kind.p12"
done
entitlements() {
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<plist version="1.0"><dict>%s</dict></plist>\n' "$1" >"$keys/e.plist"
}

good() { # name, source, options for gw sign
  local copy=$out/good/$1
  cp -a "$built/$2" "$copy"
  "$gw" sign "$copy" "${@:3}" >/dev/null
  "$gw" verify "$copy" >/dev/null
}
good tool-arm64-adhoc tool-arm64
good tool-universal-adhoc tool-universal
good tool-old-adhoc tool-old
good tool-old-rsa tool-old --certificate "$keys/rsa.p12"
good tool-ec-runtime tool-universal --certificate "$keys/ec.p12" --runtime
entitlements '<key>com.apple.security.cs.allow-jit</key><true/>'
good tool-rsa-entitled tool-universal --certificate "$keys/rsa.p12" --runtime --entitlements "$keys/e.plist"
good Adhoc.app Hello.app
# Without a team, the hardened runtime only loads the app's own framework with this entitlement.
entitlements '<key>com.apple.security.cs.disable-library-validation</key><true/>'
good Rsa.app Hello.app --certificate "$keys/rsa.p12" --runtime --entitlements "$keys/e.plist"
good Ec.app Hello.app --certificate "$keys/ec.p12" --runtime --entitlements "$keys/e.plist"

flip() { # changes one byte in the middle of the last CPU type's code
  local at=$(($(stat -c %s "$1") / 2))
  printf '\x5a' | dd of="$1" bs=1 seek=$at conv=notrunc status=none
}
bad() { # name, good source, change
  local copy=$out/bad/$1
  cp -a "$out/good/$2" "$copy"
  (cd "$copy" 2>/dev/null || cd "$out/bad"; eval "$3")
  if "$gw" verify "$copy" >/dev/null 2>&1; then echo "gw accepts the tampered $1" >&2; exit 1; fi
}
bad tool-program tool-arm64-adhoc 'flip tool-program'
bad tool-signed tool-rsa-entitled 'flip tool-signed'
bad Resource.app Adhoc.app 'echo changed >Contents/Resources/note.txt'
bad Added.app Rsa.app 'echo new >Contents/Resources/new.txt'
bad Removed.app Rsa.app 'rm Contents/Resources/note.txt'
bad Info.app Rsa.app 'sed -i s/graftwood.hello/graftwood.other/ Contents/Info.plist'
bad Helper.app Ec.app 'flip Contents/Helpers/hello-helper'
bad Framework.app Ec.app 'flip Contents/Frameworks/Greeting.framework/Versions/A/Greeting'
bad Swapped.app Adhoc.app 'cp ../../good/tool-old-adhoc Contents/Helpers/hello-helper'

if [ -n "$notarized" ]; then
  mkdir "$out/stapled"
  cp -a "$notarized" "$out/stapled/"
  app=$out/stapled/$(basename "$notarized")
  rm -f "$app/Contents/CodeResources"
  "$gw" staple "$app"
  "$gw" verify "$app" >/dev/null
fi
echo "gw accepts $(ls "$out/good" | wc -l) good samples and refuses $(ls "$out/bad" | wc -l) tampered ones"
