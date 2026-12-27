# Coverage

What CI pipelines and coding agents need to build, run, test, debug, sign and ship Apple-platform apps, and how each need could be met from Linux.

Our own status is shown in the **Ours today** column (marked built or partial only where passing and failing tests exist). The results in the rest of the table belong to other projects and are labelled that way.

## Counts

124 needs, as of 27 December 2026. Each need has one status: the route we rely on to cover it fully.

| Status | Needs | Share | Meaning |
|---|---:|---:|---|
| Any Linux | 25 | 20% | Runs on any Linux without Apple software. |
| Any Linux + SDK | 13 | 10% | Runs on any Linux, but reads SDK files from the user's own copy of Xcode. |
| Apple's web service | 9 | 7% | Apple does the work on its servers. Any Linux can ask for it. |
| Our system layer | 62 | 50% | Needs the Darwin system layer we plan to write, plus Apple software the user supplies. Built for arm64 first. |
| Attached iPhone | 11 | 9% | Needs a real iPhone or iPad plugged into the Linux machine. |
| No known route | 4 | 3% | No route on Linux that we know of. |
| **Total** | **124** | | |

What the counts say:

- **120 of 124 needs (97%) have a route.** That is a count of routes, not of working features.
- **47 (38%) do not depend on the big bet.** They run on any Linux or on Apple's servers.
- **62 depend on one system layer that does not exist yet.** If it fails, those needs need a different base, or drop out. [PLAN.md](PLAN.md) tests this first, in small gates.
- **11 need a real iPhone or iPad** plugged into the Linux machine. We count them apart, because Linux alone does not cover them.
- **4 have no known route.** They are [listed at the end](#no-known-route) with the closest substitute.

A real Mac behind the same commands is a fallback. It never counts as coverage here.

## How to read the table

- **Numbers:** [M] measured by us on a reference Mac (Apple M6, 16 GB, macOS 27.0, Xcode 27.3), which was busy with other work, so its times are upper bounds. [P] published by the linked project, with the date of the result. "Read" means the page gives no date for it, so the date is the day we read the page. [E] our estimate. Claims about what works, without a figure, come from the linked pages as we read them on 27 December 2026.
- **Expected speed:** for speed, 1 times means equal to a Mac and 0.5 times means half as fast. No project has published a matched app build on Linux and a Mac, so every build speed here is an estimate.
- **Host CPU speed:** the work runs directly on the Linux machine's processor, so that processor sets the pace. One core of a rented server is usually slower than one core of a current Mac, so expect below 1 times for work that uses one core. Work that spreads over many cores can reach or pass 1 times on a larger machine [E].
- **If it works:** nobody has published a time for this route, so the estimate assumes the system layer adds little to each step. The step that builds the route will measure it.
- **Arm host, later our translation:** an x86-64 machine sends the work to an arm64 Linux machine until our own translation works.
- **SDK, simulator runtime, Xcode:** you supply these yourself. This project ships none of them. [Apple's Xcode agreement](https://www.apple.com/legal/sla/docs/xcode.pdf) has terms on how and on which hardware they may be used. Complying with it is up to you.
- **Step:** the step in [PLAN.md](PLAN.md) that covers the need fully. Some rows get a partial native version earlier, which the row says.
- **Confidence:** how sure we are that the route works, not that we will finish it.

## Projects and inputs

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Check out code, submodules, large files, locked dependencies | Any Linux | not built | Our tool + git | Same | Works; file-name case and absolute tool paths differ from a Mac [P] | About equal [E] | [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/reference) | High | L3 |
| Read Xcode projects, workspaces, schemes, settings and test plans | Any Linux | partial ([`gw project`](crates/gw-project/README.md), checked against Xcode 27.3 on two projects, SDK inputs flagged) | Our reader | Same | Several projects read them; generated schemes and the newest project format are gaps [P] | About equal [E] | [sweetpad](https://sweetpad.hyzyla.dev/blog/2026/11/21/build-xcode-projects-on-linux) · [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/buildkit/README.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | L3 |
| Pick exact Xcode, SDK and compiler versions | Any Linux + SDK | not built | Our tool, user's files | Same | Linux tools accept the SDK from a user's own Xcode download [P] | Not comparable | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/buildkit/README.md) | High | L4 |
| Resolve Swift packages, registries, locks, binary packages | Any Linux | not built | SwiftPM | Same | SwiftPM runs on Linux | Network-bound [E] | [SwiftPM](https://github.com/swiftlang/swift-package-manager/blob/HEAD/README.md) | High | L3 |
| Build and test Swift packages that use no Apple frameworks | Any Linux | not built | Swift toolchain | Same | One package in CI: 60 s on Linux x86-64, 27 s on an Arm Mac, on different hosts [P, 23 Dec 2026] | Host CPU speed [E] | [CI run](https://github.com/apple/swift-argument-parser/actions/runs/51393799101) | High | L3 |
| Generate projects with XcodeGen | Any Linux | not built | XcodeGen | Same | Builds and runs on Linux [P] | About equal [E] | [XcodeGen](https://github.com/yonaskolb/XcodeGen/blob/HEAD/README.md) · [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/buildkit/README.md) | Medium | L3 |
| Generate projects with Tuist | Our system layer | not built | Tuist's Mac version on our layer | Arm host, later our translation | Official Linux version leaves out `generate`; x86sim converts a subset [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [Tuist](https://docs.tuist.dev/en/guides/quick-start/install-tuist) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | S5 |
| CocoaPods, with hooks that run on Linux | Any Linux | not built | CocoaPods | Same | A Pods workspace built on Linux [P] | About equal [E] | [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/react-native) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | L3 |
| Carthage | Any Linux + SDK | not built | Prebuilt libraries, then native builds | Same | One example built on Linux [P] | Host CPU speed [E] | [Carthage](https://github.com/Carthage/Carthage/blob/HEAD/README.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | L4 |
| Bazel with Apple rules | Our system layer | not built | Apple's tools on our layer | Arm host, later our translation | Toolchain lookup fails on Linux [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/tools/dev/bazel/README.md) | Low | S5 |

## Compiling

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Command-line tools that need no Apple SDK (pure Go, or already compiled) | Any Linux | not built | Native | Same | Built and packaged without an SDK [P] | Host CPU speed [E] | [xcodebuild action](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/blob/HEAD/README.md) | High | L1 |
| Rust, C, C++, Objective-C, Zig and cgo for macOS | Any Linux + SDK | not built | Native | Same | Tiny two-CPU sample: 4 s on Arm, 5 s on x86-64 [P, 27 Dec 2026] | Host CPU speed [E] | [CI run](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/actions/runs/52079708361) · [Rust](https://doc.rust-lang.org/rustc/platform-support/apple-darwin.html) | High | L4 |
| Swift and Objective-C apps for iPhone, simulator and Mac | Any Linux + SDK | not built | Native | Same | SwiftUI template in 5.81 s on Arm [P, 23 Nov 2026]; AppKit sample for two CPUs in 103 s on x86-64 [P, 26 Dec 2026] | Host CPU speed [E]; nobody has published a matched comparison | [Arm receipt](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-11-23-fedora-45-asahi-distrobox.md) · [x86-64 CI run](https://github.com/ios-linux/darwinkit/actions/runs/51934337535) | Medium | L4 |
| Linking, libraries, universal binaries, XCFrameworks | Any Linux + SDK | partial (universal binaries) | LLVM's linker and tools | Same | Works, with documented differences from Apple's linker | Host CPU speed [E] | [LLVM](https://lld.llvm.org/MachO/index.html) · [differences](https://lld.llvm.org/MachO/ld64-vs-lld.html) | High | L4 |
| Macros, build plugins and script phases that run on Linux | Any Linux + SDK | not built | Native | Same | Package macros and Apple's common ones work [P] | Host CPU speed [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/buildkit/README.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | L4 |
| Fast rebuilds and shared build caches | Any Linux + SDK | not built | Swift Build + our cache keys | Same | The build engine Xcode uses is open source and runs on Linux | Host CPU speed [E] | [Swift Build](https://github.com/swiftlang/swift-build/blob/HEAD/README.md) | Medium | L4 |
| Any project through Apple's own `xcodebuild`, including hooks, plugins and scripts that call Mac-only programs | Our system layer | not built | Our layer | Arm host, later our translation | Xcode 27.3 without a screen on a hosted Arm runner, signing off; no build times published [P, 27 Dec 2026] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [xcodebuild action](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/blob/HEAD/README.md) | Medium | S5 |
| React Native and Expo, native part, with scripts that run on Linux | Any Linux + SDK | not built | Native | Same | Samples build [P] | Host CPU speed [E] | [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/react-native) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | L4 |
| React Native and Expo, JavaScript-only change put into an already built app | Any Linux | not built | Our tool | Same | Works, and refuses when native code changed [P] | Faster: no native build [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/ci.md) | High | L2 |
| Flutter | Any Linux + SDK | not built | Native | Same | Plugin sample built clean in 47 s after 727 s of first setup, x86-64 [P, 8 Oct 2026] | Host CPU speed [E] | [receipt](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-10-08-flutter-ios.md) | Medium | L4 |
| Kotlin Multiplatform and Compose | Our system layer | not built | Apple's tools on our layer | Arm host, later our translation | JetBrains does not support final Apple binaries from Linux; others report nonstandard links [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [Kotlin](https://kotlinlang.org/docs/native-target-support.html) · [ios-on-linux](https://github.com/ios-linux/ios-on-linux/blob/HEAD/README.md) | Medium | S5 |
| Tauri, Capacitor, Ionic, .NET, Unity, Godot | Any Linux + SDK | not built | Native | Same | Samples of each built [P] | Host CPU speed [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) · [Tauri](https://v2.tauri.app/distribute/sign/macos/) | Low | L4 |
| Unreal Engine for iPhone | Our system layer | not built | Apple's tools on our layer | Arm host, later our translation | Does not build on Linux [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Low | S5 |
| Electron app bundles, with native add-ons already built | Any Linux | not built | Our tool | Same | Assembled on Linux [P] | About equal [E] | [Electron](https://www.electronjs.org/docs/latest/tutorial/code-signing) · [Apple](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) | Medium | L2 |
| Test bundles (build for testing) | Any Linux + SDK | not built | Native | Same | Unit and UI test bundles built on Linux, 14 of 14 sample results equal to Apple's [P, read 27 Dec 2026] | Host CPU speed [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | L4 |

## Resources and bundles

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Asset catalogs and app icons | Any Linux | not built | Our compiler | Same | Independent compilers exist; one report ties a stuck upload to its catalog [P, 9 Oct 2026] | About equal [E] | [AssetKit](https://github.com/joshuaswarren/AssetKit/blob/HEAD/README.md) · [receipt](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-10-09-no-xcode-testflight.md) | Medium | L4 |
| Icon Composer layered icons | Our system layer | not built | Apple's tool on our layer; flat versions in L4 | Arm host, later our translation | Only flat light, dark and tinted versions reported [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [Apple](https://developer.apple.com/documentation/xcode/creating-your-app-icon-using-icon-composer) · [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/reference) | Medium | S5 |
| Storyboards and xibs | Our system layer | not built | Apple's tool on our layer; a subset in L4 | Arm host, later our translation | Partial independent compilers [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | S5 |
| Strings, string catalogs, localization | Any Linux | not built | Our compiler | Same | Works [P] | About equal [E] | [Apple](https://developer.apple.com/documentation/xcode/localizing-and-varying-text-with-a-string-catalog) · [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/buildkit/README.md) | Medium | L4 |
| Core Data models and migrations | Our system layer | not built | Apple's tool on our layer; a subset in L4 | Arm host, later our translation | Partial [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [Apple](https://developer.apple.com/documentation/coredata/migrating-your-data-model-automatically) · [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/reference) | Medium | S5 |
| Metal shaders | Our system layer | not built | Apple's compiler on our layer | Arm host, later our translation | An open compiler matched 876 GPU outputs for macOS; iOS not shown [P, 29 Nov 2026] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [sweetpad-metal](https://github.com/sweetpad-dev/sweetpad-metal/blob/HEAD/README.md) | Medium | S5 |
| Core ML, SceneKit and RealityKit files, texture atlases, sticker packs | Our system layer | not built | Apple's tools on our layer | Arm host, later our translation | No complete independent tools [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/buildkit/README.md) · [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/reference) | Low | S5 |
| App Intents and Shortcuts metadata | Our system layer | not built | Apple's tool on our layer | Arm host, later our translation | Partial or skipped [P] | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [Apple](https://developer.apple.com/documentation/appintents/creating-your-first-app-intent) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/BUILDING-APPS.md) | Medium | S5 |
| App information files, privacy manifests, usage texts | Any Linux | not built | Our tool | Same | Plain documented files | About equal [E] | [Apple](https://developer.apple.com/documentation/bundleresources/privacy-manifest-files) | High | L2 |
| Debug symbols, stripping, matching symbols to binaries | Any Linux | not built | LLVM's tools | Same | Works | Host CPU speed [E] | [LLVM](https://llvm.org/docs/CommandGuide/dsymutil.html) | High | L2 |
| Widgets, app extensions, App Clips, watch companions | Any Linux + SDK | not built | Native | Same | Examples of most kinds [P] | Host CPU speed [E] | [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/reference) · [receipt](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-11-18-tvos-watchos-visionos-parity.md) | Medium | L4 |
| Mac helpers, XPC services, plug-ins, system extensions | Any Linux + SDK | not built | Native | Same | Layout is documented; few examples | Host CPU speed [E] | [Apple](https://developer.apple.com/documentation/bundleresources/placing-content-in-a-bundle) | Medium | L4 |
| Archive and `.ipa` export | Any Linux | partial (`.ipa`) | Our tool | Same | Reported; one Linux-built app reached "valid" on TestFlight, none is shown to have passed App Review [P, 9 Oct 2026] | About equal [E] | [sweetpad](https://sweetpad.hyzyla.dev/docs/cli/linux/signing-and-testing) · [receipt](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-10-09-no-xcode-testflight.md) | Medium | L2 |
| App thinning, size reports, on-demand resources | Our system layer | not built | Apple's export on our layer | Arm host, later our translation | No complete independent tool; the App Store makes the real variants | Host CPU speed if it works; from x86-64 add the transfer to the Arm host [E] | [Apple](https://developer.apple.com/documentation/xcode/reducing-your-app-s-size) | Medium | S5 |

## Signing and release

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Certificates, devices, app IDs, provisioning profiles | Apple's web service | not built | App Store Connect API | Same | Documented API | Network-bound [E] | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/profiles) | High | L2 |
| First app record, agreements, privacy answers | Apple's web service | not built | Apple's website, by a person | Same | No API for all of it | Same work | [Apple](https://developer.apple.com/help/app-store-connect/create-an-app-record/add-a-new-app/) | High | L2 |
| Sign apps, extensions and binaries with your own certificate | Any Linux | partial ([`gw sign`](crates/gw/tests/mac/README.md), Mac apps, frameworks and tools, ad hoc and test certificates) | Our signer | Same | Independent signers exist, with documented gaps [P] | Equal or faster [E] | [Apple](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes) · [gaps](https://gregoryszorc.com/docs/apple-codesign/main/apple_codesign_quirks.html) | Medium | L1 |
| Automatic signing with Apple-held certificates | Our system layer | not built | `xcodebuild` on our layer | Arm host, later our translation | Not shown by anyone. Your own certificate is the substitute | About equal if it works: mostly waiting for Apple's servers [E] | [Apple](https://developer.apple.com/help/account/certificates/cloud-managed-certificates/) | Low | S5 |
| Inspect a release: signatures, entitlements, CPU types, missing files | Any Linux | partial ([`gw verify`](crates/gw/tests/mac/README.md), Mac signatures, nested code, sealed files and tickets) | Our checker | Same | Structure checks work; they do not prove Apple's trust [P] | Equal or faster [E] | [xcodebuild action](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/blob/HEAD/README.md) | High | L1 |
| First-open check (Gatekeeper), as on a customer's Mac | Our system layer | not built | macOS on our layer | Arm host, later our translation | Not shown. Until then: the reference Mac | About equal if it works: a short check, partly network-bound [E] | [Apple](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) | Low | S6 |
| Notarize | Apple's web service | partial ([`gw notarize`](crates/gw/tests/notarize_and_staple.rs), stand-in server only) | Apple's notary API | Same | Documented to work without a Mac | Same wait: Apple's queue | [Apple](https://developer.apple.com/documentation/notaryapi/submitting-software-for-notarization-over-the-web) | High | L1 |
| Staple the notarization ticket, also later | Apple's web service | partial ([`gw staple`](crates/gw/tests/mac/README.md), apps only, checked on a previously notarized app) | Fetch the ticket, attach it ourselves: apps in L1, DMG and PKG in L2 | Same | Independent stapling reported [P]. Apple offers no stapling for a bare command-line tool or a ZIP, so a tool ships in a stapled DMG or PKG | Network-bound [E] | [Apple](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow) · [tool](https://gregoryszorc.com/docs/apple-codesign/main/) | Medium | L2 |
| ZIP, DMG and PKG | Any Linux | built (unsigned; signing hooks ready) | Our packager | Same | Built on Linux in CI [P, 27 Dec 2026] | About equal [E] | [CI run](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/actions/runs/52079708361) · [Apple](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution) | Medium | L2 |
| Upload to TestFlight and both App Stores | Apple's web service | not built | App Store Connect API | Same | Documented for `.ipa` and `.pkg`. One upload took about 2 min to process, another stalled over 4 h [P, 9 Oct 2026] | Same wait: Apple's queue | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/build-uploads) · [receipt](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-10-09-no-xcode-testflight.md) | High | L2 |
| TestFlight groups, testers, export compliance | Apple's web service | not built | App Store Connect API | Same | Documented API | Network-bound [E] | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/beta-groups) | High | L2 |
| Store text, pricing, versions | Apple's web service | not built | App Store Connect API | Same | Documented API; a few answers only on the website | Network-bound [E] | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/app-store-versions) | High | L2 |
| Store screenshots and previews | Our system layer | not built | Capture on our layer, upload by API | Arm host, later our translation | Upload is documented; capture needs a simulator | As simulator rows | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/app-screenshots) | High | S3 |
| Submit for review, phased release | Apple's web service | not built | App Store Connect API | Same | Documented API | Network-bound [E] | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/review-submissions) | High | L2 |
| Sparkle updates for Mac apps | Any Linux | not built | Our tool | Same | Open, documented format | About equal [E] | [Sparkle](https://sparkle-project.org/documentation/publishing/) | High | L2 |
| Start and follow Xcode Cloud builds | Apple's web service | not built | App Store Connect API | Same | Documented; the build itself runs on Apple's Macs | Same | [Apple](https://developer.apple.com/documentation/appstoreconnectapi/xcode-cloud-workflows-and-builds) | High | L2 |

## Simulator

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Boot, shut down, restart | Our system layer | not built | Our layer | Arm host, later our translation | iOS 26.5 on Arm: new device to app on screen in 8.4 to 8.6 s [P, 15 to 18 Dec 2026]. iOS 27 on x86-64: about 14 s [P, 15 Nov 2026] | Takes 1 to 3 times as long [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S3 |
| Create, clone, erase, rename, delete, pair with a watch | Our system layer | not built | Our tool | Arm host, later our translation | Nearly all of Apple's commands on x86-64 [P] | Equal or faster [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S3 |
| Warm devices to lease, reset and hand back | Our system layer | not built | Freeze, thaw, copy-on-write files | Arm host, later our translation | Thaw in about 0.1 s [P, read 27 Dec 2026]; Apple has no equivalent | Faster [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) · [limits](https://github.com/x86sim/x86sim/blob/HEAD/docs/LIMITS.md) | Medium | S3 |
| Many devices on one machine, with limits | Our system layer | not built | Our tool | Arm host, later our translation | 32 busy devices on 8 virtual Arm CPUs without a failed tap; the CPU was full from about 12 [P, 18 Dec 2026] | More devices per machine [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) | High | S3 |
| Install, launch, stop, open links, read app files | Our system layer | not built | Our layer | Arm host, later our translation | App launch to first frame 0.4 to 0.7 s on x86-64 [P, read 27 Dec 2026] | 0.3 to 1 times [E] | [agent-sim](https://github.com/Developing-Gamer/agent-sim/blob/HEAD/docs/BENCHMARKS.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S2 |
| Photos, contacts, permissions, clipboard, dark mode, text size, language, fixed clock | Our system layer | not built | The runtime's services + our tool | Arm host, later our translation | Works, except adding certificates [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S3 |
| iPhone and iPad models | Our system layer | not built | Device descriptions | Arm host, later our translation | 85 models across platforms [P, read 27 Dec 2026] | Not comparable | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/README.md) | High | S3 |
| iOS 27 | Our system layer | not built | Our layer | Arm host, later our translation | x86-64: works. Arm: shown inside a macOS guest on one tablet, in an unmerged change [P, 26 Dec 2026] | As boot and CPU rows | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) · [iDroid](https://github.com/tiann/iDroid/pull/5165) | Medium | S1 |
| iOS 26 | Our system layer | not built | Our layer | Arm host, later our translation | Arm: works with 26.5 [P, 18 Dec 2026] | About host CPU speed [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/compatibility.md) | High | S7 |
| iOS 18 and older | Our system layer | not built | Our layer, extra work per version | Arm host, later our translation | Nobody shows it | As the iOS 26 and 27 rows if it works [E] | None found | Low | S7 |

## Seeing and driving an app

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Read the screen as text, with stable names and changes only | Our system layer | not built | The runtime's accessibility service | Arm host, later our translation | 14 ms from the command line [P, agent-sim 0.4.0, read 27 Dec 2026] | Faster [E] | [agent-sim](https://github.com/Developing-Gamer/agent-sim/blob/HEAD/docs/BENCHMARKS.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/AGENT-TOOLS.md) | High | S3 |
| Tap, type, swipe, buttons, rotate | Our system layer | not built | Our input device | Arm host, later our translation | Touch to first new frame 13.5 ms on a fast x86-64 CPU [P, read 27 Dec 2026] | Equal [E] | [agent-sim](https://github.com/Developing-Gamer/agent-sim/blob/HEAD/docs/BENCHMARKS.md) | High | S2 |
| Act, wait until still, get the new screen in one call | Our system layer | not built | Our tool | Arm host, later our translation | Checked tap 291 ms on Arm [P, 18 Dec 2026]; tap with settled screen 1.5 to 1.8 s on x86-64 [P, agent-sim 0.4.0, read 27 Dec 2026] | Better than Apple's tools [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) · [agent-sim](https://github.com/Developing-Gamer/agent-sim/blob/HEAD/docs/BENCHMARKS.md) | High | S3 |
| Screenshots, video and a review page | Our system layer | not built | Read our own screen memory | Arm host, later our translation | Screenshot 7 to 10 ms [P, agent-sim 0.4.0, read 27 Dec 2026] | Faster: 0.43 to 0.45 s on the reference Mac [M] | [agent-sim](https://github.com/Developing-Gamer/agent-sim/blob/HEAD/docs/BENCHMARKS.md) | High | S3 |
| Watch a device live in a browser | Our system layer | not built | Encode our screen memory | Arm host, later our translation | 88 ms from input to changed pixel, same region [P, 15 to 16 Dec 2026] | Apple has no equivalent | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) | High | S4 |
| Accessibility audit | Our system layer | not built | Our rules over the tree | Arm host, later our translation | Works, with rules that differ from Xcode's [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S4 |

## Testing

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| XCTest and Swift Testing in a simulator | Our system layer | not built | Our layer + test files from the user's Xcode | Arm host, later our translation | Works on both CPU types [P] | Host CPU speed; translated 0.4 to 0.8 times [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/canon/docs/TESTING.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/TESTING.md) | High | S3 |
| UI tests (XCUITest) | Our system layer | not built | The runtime's test service + our runner | Arm host, later our translation | Works on x86-64 with parallel devices and retries [P] | 0.5 to 1 times per device [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/TESTING.md) | Medium | S2 |
| Appium, Maestro and similar | Our system layer | not built | Same as UI tests | Arm host, later our translation | 40 flows: 7 min 37 s on 4 Arm devices, 12 min 18 s on an M4 Mac with a different test tool [P, 17 Dec 2026] | As UI tests [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/TESTING.md) | High | S3 |
| Results: JUnit, `.xcresult`, coverage, attachments | Our system layer | not built | Our writer | Arm host, later our translation | Coverage equal to Xcode's; result bundles open in Apple's tools [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S3 |
| Split tests, retry, stop hung tests | Our system layer | not built | Our runner | Arm host, later our translation | Works [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/TESTING.md) | High | S3 |
| Picture comparison tests | Our system layer | not built | Our layer, pictures recorded on Linux | Arm host, later our translation | 48 of 76 apps match a Mac at every step on Arm [P, 17 Dec 2026] | Equal [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/compatibility.md) | Medium | S3 |
| Pictures identical to a Mac's, pixel for pixel | No known route | not built | None: different GPU arithmetic | None | Use Linux-recorded references and a small tolerance | Not comparable | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/compatibility.md) | High | None |

## Debugging and measuring

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Debugger: breakpoints, stepping, variables | Our system layer | not built | LLDB + our debug server | Arm host, later our translation | Works on x86-64, no watchpoints [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S4 |
| Swift expressions in the debugger | Our system layer | not built | LLDB matching the app's compiler | Arm host, later our translation | Works on x86-64 [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S4 |
| Readable crash reports | Our system layer | not built | Our crash handler + LLVM symbols | Arm host, later our translation | Reports exist, not in Apple's `.ips` format [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S4 |
| App and system logs | Our system layer | not built | The runtime's log service | Arm host, later our translation | Live logs work; log archives missing [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S3 |
| CPU profile | Our system layer | not built | Linux `perf` + symbols | Arm host, later our translation | Works on x86-64 [P]. Times describe the Linux machine, not an iPhone | Equal overhead [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/DEBUGGING.md) | High | S4 |
| Memory: allocations, leaks, object graph | Our system layer | not built | Hook the allocator, scan memory | Arm host, later our translation | Missing everywhere [P] | About equal if it works: recording slows the app on both sides [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S4 |
| View debugger | Our system layer | not built | Read the view tree inside the app | Arm host, later our translation | Missing everywhere [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S4 |
| Hangs, dropped frames, launch time, signposts | Our system layer | not built | Our trace points | Arm host, later our translation | Launch time tests work [P]; the rest unpublished | Equal overhead [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Low | S4 |
| File, network and system-call trace | Our system layer | not built | Our layer sees every call | Arm host, later our translation | Partial [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/protocols/NET.md) | High | S4 |
| Open Apple `.trace` files | No known route | not built | None | None | Use an open trace format; export on a Mac | Not comparable | None found | Low | None |
| Look inside a Metal frame | Our system layer | not built | Capture on the Vulkan side | Arm host, later our translation | Not published for this; the view differs from Xcode's | Slower without a graphics card, about equal with one, if it works [E] | None found | Medium | S7 |
| Address, thread and undefined-behaviour checkers | Our system layer | not built | The compiler's runtime on our layer | Arm host, later our translation | Undefined-behaviour checker works on x86-64; the other two are refused [P] | Equal on Arm [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/TESTING.md) | Low | S4 |
| SwiftUI previews as pictures | Our system layer | not built | A small host app per preview | Arm host, later our translation | Done on Macs by an open project; not on Linux | Slower than live [E] | [SnapshotPreviews](https://github.com/EmergeTools/SnapshotPreviews) | Medium | S4 |
| Xcode's live SwiftUI canvas | No known route | not built | None: it is part of Xcode's window | None | Use rendered preview pictures | Not comparable | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | None |
| Record, fake and slow down network traffic | Our system layer | not built | At our socket layer | Arm host, later our translation | Record and fake work without a proxy [P] | Better than Apple's tool [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/protocols/NET.md) | High | S4 |
| Web Inspector for Safari and web views | Our system layer | not built | WebKit's open inspector | Arm host, later our translation | Works on x86-64 [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/DEBUGGING.md) | High | S4 |

## Simulated services and hardware

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Test push messages | Our system layer | not built | The runtime's notification service | Arm host, later our translation | Works; notification extensions missing on Arm [P] | Equal [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/canon/docs/ALPHA-KNOWN-ISSUES.md) | High | S4 |
| Location and routes | Our system layer | not built | Feed the runtime's location service | Arm host, later our translation | Works [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | High | S4 |
| Camera | Our system layer | not built | Virtual camera from a picture or video | Arm host, later our translation | Works on x86-64 [P] | Better: Apple's simulator has no camera [P] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/protocols/CAMERA.md) | Medium | S4 |
| Sound and microphone | Our system layer | not built | Linux audio or a file | Arm host, later our translation | Output works; microphone not verified [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S4 |
| Face ID, motion, haptics, Bluetooth LE, NFC | Our system layer | not built | Our stand-in devices | Arm host, later our translation | Mostly works [P] | Better [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) · [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/canon/docs/ALPHA-KNOWN-ISSUES.md) | Medium | S4 |
| Test purchases (StoreKit) | Our system layer | not built | Our own local test store | Arm host, later our translation | Unsolved: products load, nothing can be bought [P] | Equal once built [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/canon/docs/ALPHA-KNOWN-ISSUES.md) · [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/TESTING.md) | Low | S4 |
| Widgets, extensions, Live Activities, keyboards | Our system layer | not built | The runtime's services | Arm host, later our translation | Mostly works [P] | Equal [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/canon/docs/ALPHA-KNOWN-ISSUES.md) | High | S3 |
| External display | Our system layer | not built | Extra virtual display | Arm host, later our translation | Missing [P] | As the main screen; each extra display adds drawing work [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Low | S7 |
| CarPlay Simulator | No known route | not built | None: a Mac app no project covers | None | Use a car unit or a real Mac | Not comparable | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | None |
| Apple Watch, Apple TV and Vision Pro simulators | Our system layer | not built | Our layer + input and screen per platform | Arm host, later our translation | All run on x86-64; the project's own checks match Apple's [P, 15 Nov 2026] | As iOS; Vision Pro needs a GPU [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | S7 |

## Real iPhones and iPads attached to Linux

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Install, launch, logs, crash reports, files | Attached iPhone | not built | Open device tools over USB | Same | Works; from iOS 17.4 without root [P] | Equal: the phone does the work [E] | [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) · [go-ios](https://github.com/danielpaulus/go-ios) | High | L5 |
| Run unit and UI tests on a device | Attached iPhone | not built | Open device tools | Same | Works; full UI tests on iOS 27 not confirmed [P] | Equal [E] | [go-ios](https://github.com/danielpaulus/go-ios) | Medium | L5 |
| Debug on a device | Attached iPhone | not built | LLDB + open device tools | Same | Works [P] | Equal [E] | [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) | Medium | L5 |
| Devices over the network | Attached iPhone | not built | Paired, encrypted tunnel | Same | Works [P] | Slightly slower transfer [E] | [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) | Medium | L5 |
| See and control a device's screen | Attached iPhone | not built | Open device tools | Same | iOS 27 and later [P] | Equal [E] | [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) | Medium | L5 |
| Speed, battery, heat, GPU and Neural Engine figures for an iPhone | Attached iPhone | not built | Read from the device | Same | Partial data through open tools [P] | Equal [E] | [go-ios](https://github.com/danielpaulus/go-ios) | Medium | L5 |
| Real push messages from Apple | Attached iPhone | not built | Real device | Same | Nothing found for simulators on Linux | Equal [E] | None found | Medium | L5 |
| iCloud sync, Apple Account sign-in, Apple Pay | Attached iPhone | not built | Real device and account; fakes in tests | Same | Absent in simulators on Linux [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | L5 |
| Siri and Apple Intelligence | Attached iPhone | not built | Real device; call app intents directly in tests | Same | Siri unverified; Apple Intelligence needs a Mac behind it [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md) | Medium | L5 |
| App Attest, DeviceCheck, Secure Enclave identity | Attached iPhone | not built | Real device | Same | Tied to keys inside Apple hardware | Equal [E] | None found | Medium | L5 |
| Apps downloaded from the App Store | Attached iPhone | not built | Real device; test your own builds elsewhere | Same | Encrypted for Apple devices [P] | Equal [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/compatibility.md) | High | L5 |

## Mac apps

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Mac command-line tools and their tests | Our system layer | not built | Our layer | Arm host, later our translation | `swift test` offered on a hosted Arm runner by one project [P, 27 Dec 2026] | Host CPU speed on Arm [E] | [xcodebuild action](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/blob/HEAD/README.md) | Medium | S5 |
| Mac desktop apps: run, see, drive, test | Our system layer | not built | Our layer | Arm host, later our translation | Experimental on both CPU types. macOS 27.3.1 on x86-64 opened 40 of Apple's own apps; a click in one took about 1.2 s with a top GPU [P, 23 Dec 2026] | 0.7 to 1 times on Arm with a GPU [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/RETAIL.md) · [iDroid](https://github.com/tiann/iDroid) · [vmapple-cli](https://github.com/Lakr233/vmapple-cli) | Low | S6 |
| Electron: tests of the shared web interface | Any Linux | not built | Electron's Linux build | Same | Works today without graftwood | Equal [E] | [Electron](https://www.electronjs.org/docs/latest/tutorial/code-signing) | High | None needed |

## CI and coding agents

| Need | Status | Ours today | arm64 Linux | x86-64 Linux | Best known today (others) | Expected speed against a Mac | Evidence | Confidence | Step |
|---|---|---|---|---|---|---|---|---|---|
| Check a machine and set up the user's own Apple files, caches and disk space | Any Linux | not built | Our tool | Same | Hosted Arm runner, from nothing to the first passed flow: 7 min 18 s to 10 min 4 s, depending on size and cache [P, 16 to 18 Dec 2026] | Slower first start, then equal [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) | High | S3 |
| GitHub Actions, GitLab CI and own machines | Any Linux | not built | One action, one container image | Same | Hosted Arm Linux runners exist; standard ones have 14 GB of storage [P, read 27 Dec 2026] | Not comparable | [GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) | High | L2 |
| Keep signing keys safe and wipe them after a job | Any Linux | not built | Our tool | Same | Done by one action on every job end [P] | Equal [E] | [xcodebuild action](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/blob/HEAD/README.md) | High | L1 |
| Run code you do not trust | Any Linux | not built | A throwaway virtual machine per job | Same | Projects of this kind say they are no sandbox [P] | Adds machine start time [E] | [frostline](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/compatibility.md) · [GitHub](https://docs.github.com/en/actions/reference/security/secure-use) | High | S3 |
| Machine-readable output, step timings, tools for agents (MCP) | Any Linux | partial (`--json` and step timings) | Our tool | Same | Common in other projects [P] | Equal [E] | [x86sim](https://github.com/x86sim/x86sim/blob/HEAD/docs/AGENT-TOOLS.md) | High | L1 |
| Send a step to another machine (Arm host or real Mac) with the same command | Any Linux | not built | Our tool over SSH | Same | Common practice; nothing published to compare | Adds transfer time [E] | None found | High | S3 |

## No known route

| Need | Why | Closest substitute |
|---|---|---|
| Pictures identical to a Mac's, pixel for pixel | A different graphics processor rounds differently, and text and blur show it | Record reference pictures on Linux and compare with a small tolerance |
| Open Apple `.trace` files | The format is private and we found no complete open reader | Record in an open trace format. Export existing files on a Mac |
| Xcode's live SwiftUI canvas | It is part of Xcode's own window | Render each preview to a picture, or reload the running app |
| CarPlay Simulator | It is a separate Mac app that no project covers | A car unit, or a real Mac. Look again once Mac apps run (step S6) |

## Checked and still open

- **Build speed against a Mac:** no matched comparison of the same app exists. Step L4 will measure one.
- **App Review:** one Linux-built app reached "valid" on TestFlight [P, 9 October 2026]. We found none shown to have passed App Review.
- **iOS 27 on arm64 Linux without a macOS guest:** we found nobody showing it. It is what gate 2 tests.
