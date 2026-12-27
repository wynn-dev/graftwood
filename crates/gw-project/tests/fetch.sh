#!/usr/bin/env bash
# Run in a new directory. No code from the checkouts is executed.
set -euo pipefail
cd "${GW_FIXTURES:?set GW_FIXTURES to an empty directory}"

fetch() {
    local dir=$1 repo=$2 revision=$3
    mkdir "$dir"
    curl -fsSL --retry 3 "https://codeload.github.com/$repo/tar.gz/$revision" |
        tar -xz --strip-components=1 -C "$dir"
}

fetch NetNewsWire Ranchero-Software/NetNewsWire 3b700843c4ffdd743842e301690c3d6b456fc177
fetch IceCubesApp Dimillian/IceCubesApp 98098b9c4b5928f89f338203193c2bf40ab7f38c
# The one locked remote checkout contributing shared schemes.
mkdir packages
fetch packages/purchases-ios-spm RevenueCat/purchases-ios-spm 1b65c3baa951ad5ef4ab46f3b96a6e1dcc5cf015

mkdir -p SharedXcodeSettings
cat > SharedXcodeSettings/DeveloperSettings.xcconfig <<EOF
CODE_SIGN_IDENTITY[sdk=macosx*] = Mac Developer
CODE_SIGN_IDENTITY[sdk=iphoneos*] = iPhone Developer
CODE_SIGN_IDENTITY[sdk=iphonesimulator*] = iPhone Developer
DEVELOPMENT_TEAM = YOUR_TEAM_ID
CODE_SIGN_STYLE = Automatic
ORGANIZATION_IDENTIFIER = com.example
DEVELOPER_ENTITLEMENTS = -dev
PROVISIONING_PROFILE_SPECIFIER =
EOF
cp IceCubesApp/IceCubesApp.xcconfig.template IceCubesApp/IceCubesApp.xcconfig
