# graftwood

Build, run, test, debug, sign and ship Apple-platform apps from Linux. For CI pipelines and coding agents.

## State today

**The first step works: `gw` signs, notarizes, staples and verifies finished Mac apps and command-line tools on Linux.** Everything else is still a plan.

| Command | What works | How it was checked |
|---|---|---|
| `gw sign` | Apps, frameworks and tools, for one CPU type or universal, with all code inside them. Ad hoc or with a certificate file. Entitlements, hardened runtime, timestamp | On a Mac: Apple's `codesign` accepts the results, and the signed programs run |
| `gw verify` | Everything the signature covers, all nested code, and a stapled ticket | On a Mac: `codesign` and `gw` refuse the same tampered copies |
| `gw notarize` | Sends an app or tool to Apple's notary service, waits, and fetches the log | Only against a stand-in server that follows Apple's documentation. **Not yet used with Apple's real service** |
| `gw staple` | Fetches an app's ticket and attaches it | On a Mac: Apple's `stapler` and Gatekeeper accept a public notarized app that `gw` stapled |

The Mac checks were made with test certificates of our own, on macOS 27. [Commands and results](crates/gw/tests/mac/README.md). A signature with a real Developer ID certificate and a real notarization still wait for a developer account.

Not supported yet: disk images, installer packages, iPhone apps, Mac App Store certificates, and frameworks with more than one version. `gw` stops with an error on these. `gw verify` doesn't ask whether a certificate was revoked. Apple doesn't document the ticket format or the server that hands tickets out, so stapling can break when Apple changes them.

- [PLAN.md](PLAN.md): what we will build, in which order, how we prove it, and what could stop it.
- [COVERAGE.md](COVERAGE.md): 124 needs, the route to each on arm64 and x86-64 Linux, and the best result other projects have published.

## Use it

You need Linux on x86-64 or arm64, Rust 1.89 or newer, and OpenSSL 3 with its headers (`libssl-dev` and `pkg-config` on Debian and Ubuntu).

```sh
cargo install --git https://github.com/wynn-dev/graftwood gw

gw sign Some.app                 # ad hoc: enough to run it on your own Mac

export GW_CERTIFICATE=developer-id.p12 GW_CERTIFICATE_PASSWORD_FILE=password.txt
export GW_NOTARY_KEY=AuthKey.p8 GW_NOTARY_KEY_ID=… GW_NOTARY_ISSUER_ID=…
gw sign Some.app --runtime       # Developer ID, ready to notarize
gw notarize Some.app --log log.json
gw staple Some.app --wait 10m
gw verify Some.app
```

[`crates/gw/release-app.sh`](crates/gw/release-app.sh) does the last four in one go. Every command takes `--json`, reports how long each step took, and ends with exit code 0, 1 for a failure, 2 for wrong options, or 3 when Apple needs more time than `--timeout`. Passwords and keys come only from files and environment variables, and are never printed. `gw <command> --help` lists all options.

## The idea

- **Work that needs no Apple software** runs on any Linux: reading projects, signing, notarizing, packaging and uploading. This comes first.
- **Builds of common apps** run on any Linux with the SDK files from your own copy of Xcode.
- **The iOS Simulator** runs as ordinary Linux processes, on a system layer we write ourselves. This is a bet, and we test it early and in small steps.

One command-line tool, `gw`, does all of it.

## What you must supply

Some steps need Apple's software: Xcode, its SDK files or a simulator runtime. You get these from Apple yourself. This repository and its releases never contain them.

[Apple's Xcode agreement](https://www.apple.com/legal/sla/docs/xcode.pdf) has terms on how and on which hardware that software may be used. Complying with it is up to you.

## Licence

graftwood is under the [Apache License 2.0](LICENSE). `gw` uses OpenSSL 3 (Apache-2.0) and these Rust crates directly:

| Licence | Crates |
|---|---|
| Apache-2.0 | openssl |
| MIT or Apache-2.0 | base64, clap, serde_json, tempfile, time, ureq |
| MIT | plist, zip |
| MIT or Unlicense | walkdir |

It also contains four of Apple's public certificates, from [Apple's list](https://www.apple.com/certificateauthority/).

## Written from scratch

Other projects already do parts of this, and COVERAGE.md links them. We read their documentation and published measurements, not their source code, and we do not copy or wrap them.

graftwood is an independent project and is not connected to Apple. Apple, iPhone, macOS and Xcode are Apple's trademarks.
