# Gate 0 of the system layer: passed

The question: can our own code give programs a Mac's messages, threads, kernel events and signals on ordinary Linux, so that they behave as on a real Mac, and fast enough?

**Yes, for what the ten test programs here check, about 850 lines of output.** They were written and run on a Mac first, and what the Mac printed is the specification. The same sources print the same lines on arm64 Linux.

| Asked | Answer |
|---|---|
| Same results on the Mac and on arm64 Linux | 10 of 10 programs, every line, run after run on a hosted runner. On x86-64 the 8 that are not about arm64 |
| Cases that must fail, with the same error | In every area; about 130 of the recorded lines are errors |
| A message there and back between two processes | **1.1 to 1.3 µs** on arm64 Linux; target 5 µs, the Mac's figure 2.5 µs. See the limits of that figure below |
| Raw system calls, as Apple's loader makes them | Received and answered; about 14 to 20 ns extra each |
| Needs | An ordinary user on an unmodified kernel. No root, no kernel module, no user namespace, no ptrace |

It does not show that Apple's programs will run. None was tried, and no Apple file was used on Linux.

## Run it

```
make -C layer check                    # on Linux: build, run, compare with the Mac
layer/bench/run.sh layer/build         # the measurements
layer/run-mac.sh out                   # on a Mac: record what it prints; compare with tests/expected
```

CI does the first two on GitHub's `ubuntu-24.04-arm` and `ubuntu-24.04` for each change to `layer/`.

## How it works

**A library, no server.** `liblayer.so` is loaded into each process. All processes of one session share a 4 GB region (used sparsely) at the same address, which holds ports, rights, queued messages and one lock. Sending a message is a few memory writes and, if the receiver sleeps, one futex wake. A small helper process per session, started at the first fork, notices deaths, so that a killed process's rights go away and dead-name notices are sent.

**Threads** are Linux threads with the Mac's structures and rules around them. **Kernel events** are Linux's epoll, timerfd and pidfd plus the ports above. **Signals** arrive on a small stack of the layer's own and are then laid out the way a Mac does, because Linux on arm64 doesn't spare the 128 bytes below the stack pointer that Mac code uses.

**Raw calls.** Apple's loader and libraries don't call functions for this; they execute `svc #0x80` with a number in `x16`. Two ways receive that, and both are on by default:

1. *Rewriting.* When code is loaded, each such instruction is replaced by a jump to a few instructions nearby that call the layer.
2. *A seccomp filter* turns every system call from the addresses where Mac programs live into a signal, which continues in the same place as the rewritten call. It catches whatever the rewriting missed. Linux's own code lives at other addresses and is not affected.

`tests/raw.c` does both kinds of call itself and also passes with either way alone (`GW_RAW=rewrite`, `GW_RAW=trap`). It covers BSD errors in the carry flag, untouched registers, signals that arrive while a call waits, and unknown numbers. Syscall user dispatch, a newer mechanism for this, isn't available on the arm64 runner (`EINVAL`).

## Measurements

arm64: hosted runner `ubuntu-24.04-arm`, Neoverse-N2, 4 processors, Linux 7.0. Mac: Apple M6, 12 processors, macOS 27.0, same source. Each line is 20 runs; the arm64 medians are the range over three runners on the same day.

| Round trip, µs | arm64 Linux, median | lowest and highest run | Mac, median | lowest and highest run |
|---|---|---|---|---|
| Two processes, as the system places them | **1.05 to 1.33** | 1.03 to 1.33 | 2.24, 2.26 | 1.92 to 2.76 |
| The same through raw calls, rewriting and filter on | 1.04 to 1.28 | 1.04 to 1.34 | 2.16 | 1.77 to 2.44 |
| Raw calls through the filter alone | 19 to 20 | 18.7 to 22.2 | | |
| Confined to two processors | 3.6 to 4.2 | 3.4 to 4.3 | | |
| Confined to **one** processor | **4.9 to 6.3** | 4.2 to 6.9 | | |
| The other side has been asleep for 0.5 ms | **15 to 16** | 13.9 to 17.5 | 12.8 | 6.4 to 26.5 |
| Four busy loops running next to it | 3.3 to 8.2 | 3.2 to 398 | | |

| One call, ns (median) | arm64 Linux | Mac |
|---|---|---|
| `mach_port_mod_refs` as a function | 28 | 94 |
| the same as a raw trap, rewritten | 42 | 93 |
| the same as a raw trap, filter only | 1,380 | |
| `getppid` as a raw call, rewritten, no filter | 188 | 88 |
| `getppid` asked of Linux directly, without and with the filter | 167, 232 | |

On `ubuntu-24.04` (x86-64, three different processors) the first line is 0.46 to 0.70 µs.

**What the good figure rests on.** A waiting thread looks for an answer for up to 4 µs before it sleeps. In a quick exchange both sides stay awake, on two processors. That costs processor time, so it is limited to half the processors, and a thread whose waits turn out long does it less and less.

**Where it is slower than 5 µs, and why.**
- *After a sleep, 15 to 16 µs.* This is Linux waking a sleeping process on another processor. A bare futex exchange with no layer takes 11 to 13 µs on this runner. The Mac isn't fast here either.
- *On one processor, about 5 to 6 µs.* A bare futex exchange takes 2.6 to 3.4 µs in the same place, two switches between processes. We didn't find out what the remaining 2 µs or so are; on the x86-64 machines they are only 0.3 µs.
- *Next to busy loops* it depends on Linux's scheduler, with single runs up to 0.4 ms per message.

**How far to trust this.** Within one runner the runs differ by a few percent, between runners by about 25 percent. We don't know what else runs on the same hardware. So "about 1 µs, well under 5" is safe and the second decimal means nothing. The Mac was in use by others, at a load of 8 to 10 on 12 processors, so its figures here are a cross-check of the stated 2.5 µs, not a replacement. A loaded simulator with dozens of processes on 4 processors will see the slower lines more often than the first.

## Differences from the Mac

Seen or known, and not covered by a test that would hide them:

- Memory sent with a message is copied twice. The Mac shares it until somebody writes. Large transfers will be slower and use more memory.
- A signal that is blocked does not reach a kernel event queue watching for it until it is unblocked. The Mac counts it when it is sent.
- A kernel event queue waiting on a plain file at its end isn't told when the file grows.
- Two threads waiting on the same queue can both be told of one event.
- Several signals waiting at once are delivered in the order of Linux's numbers.
- A process killed in the middle of a change can leave shared state damaged for the others. The layer notices and says so, but repairs nothing.
- Any process in the session can write to the shared region. **This is not a sandbox**: run only code you would run anyway.
- The filter needs Linux's "no new privileges" mark, so `sudo` doesn't work below a program that makes raw calls.

## What gate 1 needs

Known, in the order we would expect to meet it:

1. **Loading.** A loader for Mac programs that maps them where they expect to be, calls `raw_rewrite` on each, and does so again for code mapped later. New mappings must be placed between 4 GB and 256 GB, because the filter and the rewriting look only there; today they go wherever Linux puts them. The search must skip data stored between instructions: a value that looks like `svc #0x80` would be changed.
2. **The thread register.** Apple's code reads `tpidrro_el0`, which Linux doesn't let a program set. Those reads have to be rewritten as well, and the filter can't catch the ones we miss. This is the riskiest item.
3. **Which side supplies the lowest libraries.** We believe the simulator uses the Mac's own `libsystem_kernel`, `libsystem_pthread` and `libsystem_platform` instead of bringing them. If so, we must write replacements with every function others import from them. To be checked first, as it decides how much of the rest arrives as raw calls at all.
4. **Many more calls.** 9 Mach traps and 8 BSD calls are answered now. The loader alone needs files, `stat`, `sysctl`, `csops`, shared-region and `ulock`/`psynch` calls. Every unknown number should be logged.
5. **Memory calls**: `vm_map`, `vm_protect`, `vm_remap`, memory entries, and mapping the shared cache.
6. **Messages to the kernel itself.** Calls on task, thread and host ports arrive as messages to a port. We offer functions; the raw form isn't answered. The newer `mach_msg2` forms (vectors, vouchers) are missing.
7. **Starting processes**: `exec` and `posix_spawn`, and processes that join a session without being forked from it. Then the service directory (`launchd`).
8. **Work queues** (what Grand Central Dispatch runs on) with their kernel event forms. The largest single piece of thread work left.
9. **Stopping and inspecting threads**: `thread_suspend`, `thread_get_state`, exception ports.
10. Smaller: file-change events, events for fork and exec, guard violations as crashes, waiting on addresses across processes, repair after a kill.

### What a hosted runner doesn't offer

Nothing gate 0 needs. For gate 1 and later, a standard arm64 runner has no syscall user dispatch, no user namespaces for ordinary users (AppArmor blocks them), no userfaultfd for ordinary users, and no `perf`. `ptrace` works only on one's own children. We didn't check for KVM. The plan above needs none of these. What is there and will be tight: 4 processors, 16 GB of memory and `/dev/shm` at half of that. Pages are 4 KB; the layer already hands out memory in the Mac's 16 KB pages.

### x86-64 runners before translation exists

Everything here but the raw calls and the arm64 processor tests builds and passes there, so x86-64 is good for developing and testing the layer with **our own programs compiled for x86-64**. It can't run any arm64 program, so nothing from gate 1 on. The raw-call path isn't built for x86-64; there it would be needed only for Mac programs compiled for x86-64.
