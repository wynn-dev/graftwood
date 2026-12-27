#!/bin/bash
# On a Mac with Xcode's command-line tools: builds the unsigned test programs into a new folder.
#   build.sh OUT
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd) out=$1
mkdir "$out"
cd "$out"

# Without the linker's own ad hoc signature, so that nothing here is signed.
build() { clang -Wl,-no_adhoc_codesign -mmacosx-version-min="${min:-12.0}" "$@"; }
plist() {
  printf '<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>CFBundleIdentifier</key><string>%s</string><key>CFBundleName</key><string>%s</string><key>CFBundleExecutable</key><string>%s</string><key>CFBundlePackageType</key><string>%s</string><key>CFBundleVersion</key><string>1</string><key>CFBundleShortVersionString</key><string>1.0</string><key>LSMinimumSystemVersion</key><string>12.0</string></dict></plist>\n' "$1" "$2" "$2" "$3"
}

build -arch arm64 "$here/hello/helper.c" -o tool-arm64
build -arch arm64 -arch x86_64 "$here/hello/helper.c" -o tool-universal
min=10.9 build -arch arm64 -arch x86_64 "$here/hello/helper.c" -o tool-old

app=Hello.app/Contents framework=Hello.app/Contents/Frameworks/Greeting.framework
mkdir -p $app/MacOS $app/Helpers $app/Resources/en.lproj $framework/Versions/A/Resources
plist graftwood.hello Hello APPL >$app/Info.plist
plist graftwood.hello.greeting Greeting FMWK >$framework/Versions/A/Resources/Info.plist
echo '"name" = "Hello";' >$app/Resources/en.lproj/Localizable.strings
echo 'A resource.' >$app/Resources/note.txt
ln -s A $framework/Versions/Current
ln -s Versions/Current/Greeting $framework/Greeting
ln -s Versions/Current/Resources $framework/Resources
build -arch arm64 -arch x86_64 -fobjc-arc -dynamiclib -framework Foundation "$here/hello/greeting.m" \
  -install_name @rpath/Greeting.framework/Versions/A/Greeting -o $framework/Versions/A/Greeting
build -arch arm64 -arch x86_64 "$here/hello/helper.c" -o $app/Helpers/hello-helper
build -arch arm64 -arch x86_64 -fobjc-arc -framework AppKit "$here/hello/main.m" \
  -F Hello.app/Contents/Frameworks -framework Greeting -rpath @executable_path/../Frameworks -o $app/MacOS/Hello
