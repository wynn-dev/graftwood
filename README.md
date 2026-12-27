# graftwood

Build, run, test, debug, sign and ship Apple-platform apps from Linux. For CI pipelines and coding agents.

## State today

**Nothing works yet.** This repository holds a plan and a list of needs, and no code.

- [PLAN.md](PLAN.md): what we will build, in which order, how we prove it, and what could stop it.
- [COVERAGE.md](COVERAGE.md): 124 needs, the route to each on arm64 and x86-64 Linux, and the best result other projects have published.

## The idea

- **Work that needs no Apple software** runs on any Linux: reading projects, signing, notarizing, packaging and uploading. This comes first.
- **Builds of common apps** run on any Linux with the SDK files from your own copy of Xcode.
- **The iOS Simulator** runs as ordinary Linux processes, on a system layer we write ourselves. This is a bet, and we test it early and in small steps.

One command-line tool, `gw`, does all of it.

## What you must supply

Some steps need Apple's software: Xcode, its SDK files or a simulator runtime. You get these from Apple yourself. This repository and its releases never contain them.

[Apple's Xcode agreement](https://www.apple.com/legal/sla/docs/xcode.pdf) has terms on how and on which hardware that software may be used. Complying with it is up to you.

## Written from scratch

Other projects already do parts of this, and COVERAGE.md links them. We read their documentation and published measurements, not their source code, and we do not copy or wrap them.

graftwood is an independent project and is not connected to Apple. Apple, iPhone, macOS and Xcode are Apple's trademarks.
