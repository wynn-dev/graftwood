#!/usr/bin/env bash
# Takes a finished, unsigned Mac app through signing, notarizing, stapling and checking, on Linux.
#
#   crates/gw/release-app.sh Some.app /path/to/new-folder
#
# The new folder must be outside any git repository. It gets the stapled app and Apple's log. The
# script stops at the first failure and never changes the app you name.
#
# Settings are environment variables. All but the optional ones are needed.
#   GW_CERTIFICATE                Developer ID Application certificate with its private key (.p12 file)
#   GW_CERTIFICATE_PASSWORD       its password; or
#   GW_CERTIFICATE_PASSWORD_FILE  a file with the password
#   GW_ENTITLEMENTS               entitlements for the app (.plist file, optional)
#   GW_NOTARY_KEY                 private key file (.p8) of an App Store Connect team API key
#   GW_NOTARY_KEY_ID              the key's ID
#   GW_NOTARY_ISSUER_ID           the issuer ID shown above the list of keys
#   GW                            the gw program (optional; default: gw from PATH)
set -euo pipefail

fail() {
  echo "release-app: $1" >&2
  exit 1
}

[ $# -eq 2 ] || fail "want two arguments: the app and a new folder for the results"
[ -d "$1" ] || fail "$1 is no app"
# Behind a link, the app itself: a copied link would lead the signing to the original.
app=$(realpath -- "$1") out=$2 gw=${GW:-gw}
[ ! -e "$out" ] || fail "$out exists already; name a new folder"
for name in GW_CERTIFICATE GW_NOTARY_KEY GW_NOTARY_KEY_ID GW_NOTARY_ISSUER_ID; do
  [ -n "${!name:-}" ] || fail "the variable $name is missing"
done
[ -n "${GW_CERTIFICATE_PASSWORD+set}${GW_CERTIFICATE_PASSWORD_FILE:-}" ] ||
  fail "set GW_CERTIFICATE_PASSWORD_FILE or GW_CERTIFICATE_PASSWORD"
if git -C "$(dirname "$out")" rev-parse --git-dir >/dev/null 2>&1; then
  fail "$out is inside a git repository; name a folder outside of it"
fi

mkdir "$out"
cp -a "$app" "$out/"
app=$out/$(basename "$app")

echo "== sign"
"$gw" sign "$app" --runtime ${GW_ENTITLEMENTS:+--entitlements "$GW_ENTITLEMENTS"}
echo "== notarize"
"$gw" notarize "$app" --log "$out/notary-log.json"
echo "== staple"
"$gw" staple "$app" --wait 10m
echo "== verify"
"$gw" verify "$app"
echo "Ready: $app"
