# gw-project

Read a project without running its scripts, invoking Swift or contacting a registry. Use [`gw project`](../../README.md#use-it) from your checkout.

```sh
gw project Demo.xcodeproj --configuration Debug SDKROOT=iphoneos
gw project Demo.xcworkspace --json --arch arm64 CURRENT_PROJECT_VERSION=42
gw project Demo.xctestplan
```

With `--json`, the result is in `workspace` for both projects and workspaces, or in `test_plan` for a standalone test plan. Each target lists settings that need external inputs under `needs_sdk`.

In Rust, `read(path, &Options)` returns a serializable `Workspace`. Its text display lists targets, settings, phases, inputs, packages, shared schemes and test plans. Select a configuration explicitly or use the project's default. Scheme actions expose their own configuration names. Pass the desired build entries' target IDs to `ordered_targets` for prerequisite-first order. Project order and phase order are preserved separately. Files are relative to the project root unless absolute or rooted at a build variable such as `$(SDKROOT)`.

The reader applies project xcconfig, project inline settings, target xcconfig, target inline settings and command-line overrides in that order. Use `--default-sdk` for a destination when a target leaves its SDK unspecified or automatic. Pass `SDKROOT=...` to force one. The SDK selector stays symbolic. Unknown variables remain visible in the result. `needs_sdk` identifies external inputs and settings with possible toolchain additions. An inherited list shows the portion supplied by the project. Build directories, compiler and platform defaults, test plug-ins and the final link environment require the user's installation and build context.

Package references, product names and lockfile pins are inputs for a later resolver. Local scheme discovery recognizes literal Swift package products and tests. Pass `--checkouts DIR` to read shared schemes from already downloaded packages under `DIR/<identity>`. No package gets built.

## Limits

- Text OpenStep projects, XML workspaces and shared schemes, JSON version 1 test plans. No binary projects, per-user scheme preferences or arbitrary Swift manifest evaluation. Generated schemes cover common products. They do not reconstruct every Xcode action.
- Native and aggregate targets, explicit dependencies and direct links to another target's product. Cross-project dependencies require the referenced projects in the workspace and unambiguous target IDs. No inference from linker flags, scripts or build rules. Shell phases are reported as data.
- Conditions support `sdk`, `config` and `arch`. Includes use quoted paths relative to their file. Nested variable names, all of Xcode's value transformations, Xcode search paths and platform variants such as Catalyst are outside this subset.
- Synchronized folders support target membership exceptions, localized groups and explicit folder references. Custom file types and per-phase exception sets are rejected. File classification covers common source formats and bundles. Other ordinary files go into resources. Membership is compared as a multiset within each phase.

## Check the reference projects on Linux

Run from `crates/gw-project`. The [pinned comparison](tests/pinned.rs) checks target, scheme and configuration names, file membership by build phase and 2,178 project, xcconfig and command-line setting values against Xcode 27.3. After path and whitespace normalization, 2,168 values match. The test checks each of the ten remaining differences and requires the reader to flag the setting in `needs_sdk`.

| Target | Configuration | What Xcode changes |
|---|---|---|
| Both NetNewsWire test targets | Debug and Release | Adds the testing plug-in path to `OTHER_SWIFT_FLAGS` and platform-specific framework paths to `LD_RUNPATH_SEARCH_PATHS` |
| NetNewsWire-iOSTests | Debug | Changes `DEBUG_INFORMATION_FORMAT` from `dwarf` to `dwarf-with-dsym` |
| IceCubesApp | Release | Turns off `ENABLE_PREVIEWS` |

```sh
cargo test --all-targets
export GW_FIXTURES="$(mktemp -d)"
bash tests/fetch.sh
cargo test --test pinned -- --ignored --nocapture
```

The checkouts stay outside the repository. The test fetches the two apps at full commit IDs and the single locked dependency contributing shared schemes. It compares all project targets in Debug and Release. The snapshots store the common settings once under `*` with per-target values alongside them. The file checks compare counts and SHA-256 digests of sorted paths separated by newlines. Localized variants are expanded and linked package products use their names.

## Refresh on a Mac with Xcode 27.3

Use a fresh fixture directory as above. The following queries run serially and let Xcode resolve packages. No build action is requested.

```bash
set -e
reader="$PWD"
cd "$GW_FIXTURES"
for d in NetNewsWire IceCubesApp; do
    args=(-project "$d/$d.xcodeproj" -skipPackageUpdates -clonedSourcePackagesDirPath "$PWD/packages" -json)
    xcodebuild "${args[@]}" -list > "$d.list"
    sdk=()
    scheme=NetNewsWire-iOS
    output=ios.index
    if [[ $d == IceCubesApp ]]; then
        sdk=(-sdk iphoneos)
        scheme=IceCubesApp
        output=ice.index
    fi
    for c in Debug Release; do
        xcodebuild "${args[@]}" -alltargets -configuration "$c" "${sdk[@]}" \
            -showBuildSettings CURRENT_PROJECT_VERSION=9999 > "$d.$c.json"
    done
    xcodebuild "${args[@]}" -scheme "$scheme" -destination generic/platform=iOS \
        -derivedDataPath "$PWD/index" -showBuildSettingsForIndex > "$output"
done
python3 "$reader/tests/reference.py" > snapshots.jsonl
```

The reducer uses Apple's `plutil` to identify project-defined keys independently. It strips outer whitespace, maps omitted empty assignments to empty strings and replaces machine paths with symbolic roots. The index JSON confirms Swift and Objective-C sources for each iOS app. The project and target records in the index query's PIF cache supply the resolved build phases for every target, including resources, linked products and copies. That cache format may change with Xcode. Review the two reduced JSON objects before replacing the snapshots, then discard the entire fixture directory. Never commit the raw outputs.
