# Checks with Apple's own tools

CI has no Mac, so these three scripts are run by hand when signing or stapling changes.

1. On a Mac: `crates/gw/tests/mac/build.sh built` compiles the test programs in `hello/`: three small tools and an app with a framework and a helper. Nothing is signed.
2. On Linux, with a copy of `built`: `GW=target/release/gw crates/gw/tests/mac/samples.sh built samples Notarized.app` signs them, breaks copies of them, and checks that `gw verify` tells them apart. It makes its own certificates and uses Apple's public timestamp server. `Notarized.app` can be any app that Apple has notarized. The script removes its ticket and lets `gw staple` fetch and attach it again.
3. On a Mac, with a copy of `samples`: `crates/gw/tests/mac/check.sh samples` lets Apple's tools judge. It changes no setting.

## Last run

27 December 2026, macOS 27.0 (arm64), Xcode 27.3. All 31 checks were as expected:

| Command | Samples | Result |
|---|---|---|
| `codesign --verify --deep --strict` | 9 signed by `gw`: arm64 and universal tools, one with macOS 10.9 as its oldest system; the app. Ad hoc, with an RSA and with an elliptic curve certificate, with entitlements, hardened runtime and timestamp | All accepted |
| `codesign --verify --deep --strict` | 9 changed after signing: program, signature data, resource changed, added and removed, `Info.plist`, helper, framework, helper swapped for another signed program | All refused, by `gw verify` too |
| Running them | The same 9 signed programs. Unsigned, the arm64 tool is killed (exit 137) | All ran |
| `spctl --assess` | The app signed with our own certificate | Refused, as it must be: Gatekeeper trusts only Apple's certificates |
| `stapler validate`, `codesign --verify --deep --strict`, `spctl --assess` | [Maccy](https://github.com/p0deje/Maccy) 2.8.0 with the ticket that `gw` stapled | All accepted |

Also compared with what `codesign` itself writes for the same programs: an arm64 tool with hardened runtime and entitlements, and an x86-64 tool for macOS 10.9, came out byte for byte the same.

macOS kills a program whose entitlements it can't make sense of, such as made-up ones with a number or a dictionary, whoever signed it. `gw` and `codesign` both sign those without complaint.
