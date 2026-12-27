# Plan

As of 27 December 2026, [`gw`](README.md#state-today) reads Xcode projects and can sign, verify and staple Mac apps on Linux. Parts of L1 and L3 work. The tables below describe the goals for each step.

Numbers are marked [M] measured by us on a reference Mac, [P] published by the linked project, or [E] estimated. The needs behind each step are in [COVERAGE.md](COVERAGE.md).

## Goal

Every need of a CI pipeline or coding agent that works on Apple-platform apps, met from Linux. iOS and macOS come first. 120 of the 124 needs we listed have a route: 47 on any Linux or through Apple's web services, 62 through a system layer we must write, and 11 with a real iPhone attached.

## Proven, and a bet

| Part | Where it stands |
|---|---|
| Sign, notarize, package, upload from Linux | Shown by others, piece by piece. [One Linux-built app reached "valid" on TestFlight](https://github.com/joshuaswarren/omarchy-apple-dev/blob/HEAD/receipts/2026-10-09-no-xcode-testflight.md) [P, 9 October 2026]. None is shown to have passed App Review |
| Build common apps natively on Linux | Shown by others for templates, samples and some open-source apps. No matched speed comparison with a Mac exists |
| iOS Simulator as Linux processes | Shown by others: [iOS 26.5 on arm64](https://github.com/Crowd-Volt/frostline/blob/HEAD/docs/numbers.md) and [iOS 27 on x86-64](https://github.com/x86sim/x86sim/blob/HEAD/docs/PARITY.md). Both build on Darling, a project from 2012 |
| The same from scratch, with iOS 27 on arm64 | **A bet.** We found nobody who has done it |
| Apple's own build tools on that layer | **A bet.** [Xcode 27.3 runs on an Arm runner](https://github.com/owngoal-dev/xcodebuild-linux-action-arm64/blob/HEAD/README.md) through iDroid, another project [P, 27 December 2026] |
| Mac desktop apps on that layer | **The longest bet.** Experimental everywhere |

## Planned design

**One tool.** `gw` is the only thing to learn. A thin MCP server, one CI action and one container image call the same engine. Each command can print JSON, says how long each step took, and says where it ran.

**On any Linux.** `gw` reads projects, compiles, compiles resources, signs, packages and talks to Apple's web services. Compiling for Apple platforms reads SDK files from the user's own Xcode.

**The system layer.** It lets programs made for Apple's simulator run as ordinary Linux processes, without a virtual machine. It has five parts:

1. A loader, and the three system libraries that Apple's simulator runtime expects from the Mac below it.
2. One service process that provides Mach messages, tasks and service start-up.
3. Device services: screen, touch, camera, sound and location.
4. A Metal server that draws through Vulkan. It starts on the processor alone, with Mesa's software driver, and uses a graphics card later.
5. A test runner and a debug server, both driven by `gw`.

**arm64 first.** iOS 27 simulator runtimes contain arm64 code only [M, from Apple's download catalogue]. On an arm64 machine that code runs directly. On x86-64, `gw` sends the work to an arm64 Linux machine over SSH until our own translation is ready.

**Fallbacks have names.** A real Mac or an attached iPhone can sit behind the same commands. Each time one is used, `gw` says so. A Mac never counts as Linux coverage.

**Not a sandbox.** The layer does not contain hostile code. Untrusted jobs get one throwaway virtual machine each.

Left out until somebody needs it: a public daemon protocol, client libraries, an HTTP server for agents, and a separate CI action per feature.

## What you supply

- **Your SDK files, simulator runtime and Xcode**, from Apple. `gw` reads your copy in place and never uploads or redistributes it. [Apple's Xcode agreement](https://www.apple.com/legal/sla/docs/xcode.pdf) has terms on how and on which hardware they may be used. Complying with it is up to you.
- **Your own Apple Developer account and certificates** for signing, notarizing and uploading.

## What we write, and what we build on

We write `gw`, the project reader, the resource compilers, the signer, the packagers, the Apple web clients, the system layer, the Metal server, the test runner and later the translator. The tool is written in Rust. We plan to use C and C++ for the layer.

We read other Linux projects' documentation and measurements, not their source, and copy nothing from them.

| Foundation | Used for | Licence |
|---|---|---|
| Linux kernel | Everything | GPL-2.0 with the system-call note |
| KVM | Only the throwaway virtual machine around untrusted jobs | GPL-2.0 (part of Linux) |
| Swift, SwiftPM, Swift Build, llbuild, libdispatch, Swift Testing | Compiling, packages, builds | Apache-2.0 with the Swift runtime exception |
| LLVM, Clang, LLD, LLDB | Compiling, linking, debugging | Apache-2.0 with the LLVM exception |
| Mesa | Vulkan drivers, software drawing | Mostly MIT |
| SPIR-V Tools | Checking shaders | Apache-2.0 |
| WebKit's Web Inspector | Debugging web views | LGPL-2.1 and BSD |
| OpenSSL 3, libcurl | Signatures, web requests | Apache-2.0, curl licence |
| go-ios, or libimobiledevice | Attached iPhones, run as separate programs | MIT, LGPL-2.1 |
| pymobiledevice3 (optional) | Attached iPhones, run as a separate program | GPL-3.0 |
| dynarmic (optional) | A possible start for translation | 0BSD |

Apple's published kernel and loader sources (APSL 2.0) are reference reading only. We copy no code from them. We check each licence again when we first add the dependency.

## Order of work

The two tracks run at the same time.

### Track 1: any Linux

| Step | What you can do afterwards | Proof |
|---|---|---|
| **L1 Sign and notarize** (first usable result) | Take a finished Mac app, sign it, notarize it, staple the ticket and check it, all from Linux. Sign and notarize a finished command-line tool; Apple offers no stapling for a bare tool | On the reference Mac, Apple's `codesign`, `spctl` and `stapler` accept the app, and a downloaded copy opens. For a tool, `codesign` accepts the signature and finds the notarization online. Broken inputs are refused |
| **L2 Package and deliver** | Make ZIP, DMG, PKG and `.ipa`, staple the DMG and PKG (also the way to ship a tool with its ticket), join two CPU types, upload, manage TestFlight and store data. Use one CI action and one container image | The packages install on the reference Mac, and `stapler` accepts a DMG and a PKG that carry a command-line tool. A test app reaches "valid" on TestFlight |
| **L3 Read projects** | Read Xcode projects and test plans, resolve packages, build and test portable Swift packages | Settings and file lists equal what Xcode prints for the same public projects |
| **L4 Build common apps** | Build common Swift, Objective-C, React Native, Flutter and Rust apps on any Linux with your SDK files. Anything unsupported stops with a clear message | The same commit built on both sides. We compare the contents, launch both and time both. First workload: NetNewsWire at tag `iOS-7.4.1-7256`, then Ice Cubes |
| **L5 Attached iPhones** (any time) | Install, test, debug and read logs on an iPhone plugged into Linux | The same tests on the same phone from Linux and from the Mac |

**L1 today.** In [checks on macOS 27](crates/gw/tests/mac/README.md), `codesign` accepted nine samples signed ad hoc or with test certificates and rejected nine altered copies. Gatekeeper and `stapler` accepted an already notarized app after `gw` replaced its ticket. [Notary client tests](crates/gw/tests/notarize_and_staple.rs) use a stand-in server. Developer ID signing and a real notary submission remain untested.

**L3 today.** For pinned versions of NetNewsWire and Ice Cubes, [`gw project`](crates/gw-project/README.md) matches Xcode 27.3's lists of targets, schemes and configurations and the files in each build phase. The Debug and Release comparisons flag ten toolchain differences in 2,178 setting values. The reader reports package references and pins. Package resolution, builds and tests remain planned.

### Track 2: the system layer, arm64 first

| Step | What you can do afterwards | Proof |
|---|---|---|
| **S1 Feasibility**, gates 0 to 2 | Nothing useful yet. We know whether from scratch works | Gates below, **one week at most** |
| **S2 First app**, gate 3 | Install one app, open it, tap it, pass one UI test | Gate below |
| **S3 Simulator for agents and CI** | Many devices at once, screen as text, screenshots, tests with normal result files | The same public apps, flows and tests on both sides |
| **S4 Debug, measure, simulate** | Debugger, crash reports, profiles, memory, fake network, push, location, camera, test purchases | A sample app with known faults. Both sides must find the same ones |
| **S5 Apple's build tools** | Run your own copy of `xcodebuild` and its tools on the layer, for projects L4 cannot build | L4's workloads and harder ones. Same contents, same behaviour |
| **S6 Mac desktop apps** | Open, drive and test Mac windows on Linux. Check first-open behaviour | The same app and flows on both sides |
| **S7 Widen** | x86-64 without an arm64 host, faster graphics, Watch, TV and Vision Pro, older iOS versions | Each repeats the earlier gates |

S5 is meant to replace the Mac that full builds need today. Until it works, a project that L4 cannot build needs a real Mac, and `gw` says so.

Nothing after S1 is built, or given a date, before gate 2 has an answer.

## Gates

| Gate | Pass when |
|---|---|
| **0** | Our own test programs for messages, threads, events and signals behave the same on Linux and on the reference Mac. A message there and back takes at most twice the Mac's 2.5 µs [M]. Needs no Apple software |
| **1** | Apple's simulator loader runs small Objective-C, Swift, dispatch and XPC programs on our layer, with the same output as on the Mac |
| **2** | The home screen draws its first correct frame. Starting takes under 30 s and memory stays under 3 GB |
| **3** | One app installs, opens, reports its screen as text, takes a tap and passes one XCUITest, with the same results as on the Mac |

**Stop** if the week ends without gate 2 and what is missing is unknown private behaviour rather than a list we can finish. Then there are three choices: build on Darling and give up "from scratch", use x86-64 emulation next to a pool of Macs, or keep only Track 1.

Gates 1 to 3 run Apple's software on Linux. They start only after the project owner has decided to go ahead. Gate 0 does not wait.

## How we prove things

- **Both sides, same input.** The same commit, tool versions and settings on Linux and on a reference Mac (Apple M6, 16 GB, macOS 27.0, Xcode 27.3).
- **Pass and fail.** A need is marked done only with one test that must pass and one that must fail, both run in CI.
- **Speed.** We publish a ratio only after at least ten paired runs, with the machine, cache state and spread. A benchmark session is capped at six hours.
- **Public.** Test apps, scripts and results are public, and [COVERAGE.md](COVERAGE.md) changes with the code.

## Risks

| Risk | What we do |
|---|---|
| From scratch takes far longer than others' progress suggests, because they started from Darling | The one-week limit on gates 0 to 2 |
| The simulator needs private services nobody has documented, and one missing service can make others restart forever | Log every unanswered call from day one. Add services by what the gates need |
| Each iOS release changes what the runtime expects | Support exact versions, and rerun the gates on each release |
| Apple stops offering simulator runtimes for download, or changes its terms | Track 1's signing and delivery needs no Apple software and stays useful |
| Apple refuses apps built on Linux | Test with a real submission before promising it. Keep a Mac build as the named fallback |
| A native build drops a resource without saying so | Unsupported input is an error, never a warning |
| Pictures and timing differ from a Mac | References recorded on Linux. Speed claims for iPhones come from iPhones |
| Too much at once | Two tracks, one step each at a time, and L1 useful on its own |
