#!/bin/bash
# On a Mac: lets Apple's own tools judge the folder that samples.sh made. Changes no setting.
#   check.sh SAMPLES
cd "$1" || exit 2
wrong=0
expect() { # what to expect: yes, no, or a line of output; then the command
  local said code
  said=$("${@:2}" 2>&1)
  code=$?
  case $1 in
    yes) [ $code -eq 0 ] ;;
    no) [ $code -ne 0 ] ;;
    *) [ $code -eq 0 ] && [ "$said" = "$1" ] ;;
  esac && echo "ok      $code  ${*:2}" && return
  echo "WRONG   $code  ${*:2}"
  echo "$said" | sed 's/^/        /'
  wrong=1
}

for sample in good/*; do expect yes codesign --verify --deep --strict "$sample"; done
for sample in bad/*; do expect no codesign --verify --deep --strict "$sample"; done
for tool in good/tool-*; do expect "hello from the helper" "$tool"; done
for app in good/*.app; do
  expect "hello from the framework, hello from the helper" "$app/Contents/MacOS/Hello" --check
done
# Gatekeeper trusts only Apple's certificates, so it must refuse our own.
expect no spctl --assess --type execute good/Rsa.app
for app in stapled/*.app; do
  [ -e "$app" ] || continue
  expect yes xcrun stapler validate "$app"
  expect yes codesign --verify --deep --strict "$app"
  expect yes spctl --assess --type execute "$app"
done
[ $wrong -eq 0 ] && echo "All as expected on macOS $(sw_vers -productVersion), $(uname -m)"
exit $wrong
