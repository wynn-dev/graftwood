#!/usr/bin/env bash
# Repeatable macOS verification script for Linux-built graftwood packaging artifacts.
#
# Expects a directory containing Linux-built artifacts:
#   - SampleMac.dmg     (HFS+ UDIF UDZO containing SampleMac.app)
#   - SampleMac.pkg     (Component flat .pkg containing SampleMac.app)
#   - SampleMac-product.pkg (Distribution product .pkg containing SampleMac.app)
#   - SampleMac.zip     (macOS ditto-compatible ZIP containing SampleMac.app)
#   - SampleIOS.ipa     (iOS IPA containing Payload/SampleIOS.app)
#   - universal-hello   (Universal arm64 + x86_64 Mach-O joined on Linux)
#
# Usage: ./verify-on-mac.sh <artifacts-dir>
set -euo pipefail

ART_DIR="${1:?usage: $0 <artifacts-dir>}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/gw-pkg-verify.XXXXXX")"
MOUNT_PT=""

cleanup() {
    if [[ -n "${MOUNT_PT}" && -d "${MOUNT_PT}" ]]; then
        hdiutil detach "${MOUNT_PT}" -force >/dev/null 2>&1 || true
    fi
    rm -rf "${WORK}"
}
trap cleanup EXIT

verify_app_tree() {
    local app="$1"
    local label="$2"

    echo "  Checking tree integrity for ${label} at ${app}"
    [[ -f "${app}/Contents/Info.plist" ]]
    [[ -x "${app}/Contents/MacOS/SampleMac" ]]
    [[ -f "${app}/Contents/Resources/Café.txt" ]]
    [[ -f "${app}/Contents/Resources/日本語/説明.txt" ]]
    [[ -f "${app}/Contents/Resources/Über/naïve.txt" ]]

    # Permissions
    local mode_bin mode_txt
    mode_bin="$(stat -f '%Lp' "${app}/Contents/MacOS/SampleMac")"
    mode_txt="$(stat -f '%Lp' "${app}/Contents/Resources/Café.txt")"
    [[ "${mode_bin}" == "755" ]] || { echo "FAIL(${label}): expected mode 755 on binary, got ${mode_bin}"; exit 1; }
    [[ "${mode_txt}" == "644" ]] || { echo "FAIL(${label}): expected mode 644 on Café.txt, got ${mode_txt}"; exit 1; }

    # Symlinks inside nested framework
    local link_cur link_bin link_res
    link_cur="$(readlink "${app}/Contents/Frameworks/Helper.framework/Versions/Current")"
    link_bin="$(readlink "${app}/Contents/Frameworks/Helper.framework/Helper")"
    link_res="$(readlink "${app}/Contents/Frameworks/Helper.framework/Resources")"
    [[ "${link_cur}" == "A" ]] || { echo "FAIL(${label}): Current -> ${link_cur}"; exit 1; }
    [[ "${link_bin}" == "Versions/Current/Helper" ]] || { echo "FAIL(${label}): Helper -> ${link_bin}"; exit 1; }
    [[ "${link_res}" == "Versions/Current/Resources" ]] || { echo "FAIL(${label}): Resources -> ${link_res}"; exit 1; }
    [[ -x "${app}/Contents/Frameworks/Helper.framework/Versions/A/Helper" ]]

    # Extended attributes
    local x_bin x_cafe x_dir
    x_bin="$(xattr -p user.graftwood.role "${app}/Contents/MacOS/SampleMac")"
    x_cafe="$(xattr -p user.graftwood.lang "${app}/Contents/Resources/Café.txt")"
    x_dir="$(xattr -p user.graftwood.dirtag "${app}/Contents/Resources/Über")"
    [[ "${x_bin}" == "main-executable" ]] || { echo "FAIL(${label}): binary xattr=${x_bin}"; exit 1; }
    [[ "${x_cafe}" == "fr-FR" ]] || { echo "FAIL(${label}): cafe xattr=${x_cafe}"; exit 1; }
    [[ "${x_dir}" == "directory-xattr" ]] || { echo "FAIL(${label}): dir xattr=${x_dir}"; exit 1; }

    echo "  PASS: ${label} tree (symlinks, permissions, xattrs, non-ASCII, nested framework)"
}

echo "=== 1. DMG: hdiutil verify + hdiutil attach ==="
hdiutil verify "${ART_DIR}/SampleMac.dmg"
MOUNT_PT="${WORK}/mnt"
mkdir -p "${MOUNT_PT}"
hdiutil attach "${ART_DIR}/SampleMac.dmg" -nobrowse -readonly -mountpoint "${MOUNT_PT}"
verify_app_tree "${MOUNT_PT}/SampleMac.app" "DMG"
[[ "$(readlink "${MOUNT_PT}/Applications")" == "/Applications" ]]
hdiutil detach "${MOUNT_PT}"
MOUNT_PT=""

echo "=== 2. Component PKG: pkgutil --expand-full + lsbom ==="
pkgutil --expand "${ART_DIR}/SampleMac.pkg" "${WORK}/pkg-raw"
lsbom "${WORK}/pkg-raw/Bom" >/dev/null
pkgutil --expand-full "${ART_DIR}/SampleMac.pkg" "${WORK}/pkg-full"
verify_app_tree "${WORK}/pkg-full/Payload/SampleMac.app" "Component PKG"

echo "=== 3. Product PKG: pkgutil --expand-full + lsbom ==="
pkgutil --expand-full "${ART_DIR}/SampleMac-product.pkg" "${WORK}/prod-full"
[[ -f "${WORK}/prod-full/Distribution" ]]
comp_dir="$(find "${WORK}/prod-full" -maxdepth 1 -name '*.pkg' -type d | head -n 1)"
lsbom "${comp_dir}/Bom" >/dev/null
verify_app_tree "${comp_dir}/Payload/SampleMac.app" "Product PKG"

echo "=== 4. ZIP: ditto -x -k ==="
ditto -x -k "${ART_DIR}/SampleMac.zip" "${WORK}/zip-out"
verify_app_tree "${WORK}/zip-out/SampleMac.app" "ZIP (ditto)"

echo "=== 5. IPA: ditto -x -k ==="
ditto -x -k "${ART_DIR}/SampleIOS.ipa" "${WORK}/ipa-out"
[[ -f "${WORK}/ipa-out/Payload/SampleIOS.app/Info.plist" ]]
[[ -x "${WORK}/ipa-out/Payload/SampleIOS.app/SampleIOS" ]]
[[ "$(xattr -p user.graftwood.ios "${WORK}/ipa-out/Payload/SampleIOS.app/SampleIOS")" == "device-bin" ]]
[[ "$(readlink "${WORK}/ipa-out/Payload/SampleIOS.app/Frameworks/CoreKit.framework/CoreKitLink")" == "CoreKit" ]]
echo "  PASS: IPA extracted via ditto with symlinks, perms, xattrs"

echo "=== 6. Universal Mach-O: lipo + execute ==="
if [[ -f "${ART_DIR}/universal-hello" ]]; then
    lipo -info "${ART_DIR}/universal-hello"
    lipo -detailed_info "${ART_DIR}/universal-hello"
    chmod +x "${ART_DIR}/universal-hello"
    out="$("${ART_DIR}/universal-hello")"
    echo "  universal binary output: ${out}"
    [[ "${out}" == "hello-from-universal" ]] || { echo "FAIL: unexpected output ${out}"; exit 1; }
    echo "  PASS: universal binary read by lipo and executed cleanly"
fi

echo "ALL MAC VERIFICATIONS PASSED"
