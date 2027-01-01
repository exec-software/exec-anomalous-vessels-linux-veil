# anomalous-vessels-linux-veil

This pre-alpha service handles selected Linux system calls for guest
processes in [Anomalous](https://github.com/exec-software/exec-anomalous).
It mounts at `vessels/linux-veil`. An opt-in test profile observes the
Android linker as it initializes its first thread.

## Build and test

Run `./setup.sh --components` in the Anomalous root to fetch the reviewed
revisions. The root supplies the workspace, toolchain selection and integration
targets. Follow its prerequisites for the selected target. To try local changes,
edit the mounted checkout and run these commands from this unit's directory.

```sh
../../djinn run -- linux-loader-entry-image
../../djinn run -- linux-loader-entry-smoke
```

## Android linker checkpoint

Version `v11` exercises 21 launches of the pinned Android 16 x86-64
linker. Launch twelve stops at `mprotect`. Launch thirteen protects
the first 16 KiB of the 48 KiB allocation and stops at `sigaltstack`.

In launch fourteen the observer reads Bionic's 24-byte `stack_t` under
the pending call. It checks that the base and size select the entire
32 KiB writable suffix and that the flags are zero. After a rejected
result of 1, the observer checks the successful registration receipt
and holds the subsequent `prctl` request to name that range.

Launch fifteen checks the same range and label pointer. The supervisor
reads the live label. The observer verifies that the naming call rejects
1 and accepts 0, then holds request 16, `mprotect(0x60180000, 40960,
PROT_READ)`.

Launch sixteen verifies that the same protection request rejects 1
and accepts 0. The ten RELRO pages become read-only. The observer then
holds request 17, a `prctl` to name 114,688 bytes at `0x6018d000`
as `.bss`.

Launch seventeen checks that the naming request rejects 1 and accepts
0. The label covers the zero-fill portion of the writable segment,
including the live thread ID word. Bionic then requests read-only
access for four pages inside that range. The observer holds request
18, `mprotect(0x60198000, 16384, PROT_READ)`.

Launch eighteen follows Bionic as it initializes its libc globals.
Requests 18 through 20 cover the same four pages. Bionic asks for
read-only access, restores write access, then makes the pages read-only
again. Each request must reject 1 and accept 0. The observer checks the
receipt for each transition and holds request 21, `gettid()`, with all
six argument words cleared.

Launch nineteen checks two consecutive `gettid()` requests. Each must
expose six zero argument words, reject 2 and return the same thread ID
of 1 registered earlier in this launch. Both replies use a zero token.
The observer checks each receipt before advancing. It holds request 23,
`mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)`,
including the zero-extended descriptor in R8. The requested page remains
unallocated in this launch.

Launch twenty serves request 23. The observer checks that an 8192-byte
proposal fails, a 4096-byte proposal reserves one page at `0x1c0000000`,
and a duplicate proposal fails. A completion naming the stack base
`0x180000000` must fail with the same token of 23 that succeeds for
the new page. The observer checks the receipt before holding request 24,
a `prctl` to name exactly that page `bionic_alloc_small_objects`.

Launch twenty-one checks that the same naming request rejects 1 and
accepts 0. The observer verifies all five `prctl` arguments and the
unused sixth word. The supervisor reads the label from the interpreter
and applies it to the page for the lifetime of this launch. The observer
checks the receipt for request 24 before reading request 25, a second
`mmap` with the same six arguments as request 23. The observer checks
the new sequence and all six arguments, then retires the caller
without allocating a second page. Signal delivery and entry into the
dynamic program remain open.

Use the [Android fixture instructions](https://github.com/exec-software/exec-anomalous-tools-android-ndk/blob/main/README.md)
to set `ANOMALOUS_ANDROID_PROGRAM` and `ANOMALOUS_ANDROID_RUNTIME`.
From this mounted unit, run `../../djinn run -- android-linker-smoke`
with a matching Anomalous root. The test runs at 96 and 320 MiB. The
external Android binaries stay outside this source package.

## Package the source

Use the [Execute Starter Kit](https://github.com/exec-software/exec/blob/b1544f1ca078d34c90cca51ac9e07c5f2b9795e1/docs/projects.md)
with `KIT` set to its absolute checkout path. Inspection, checking and
source packaging work in a standalone clone. The build and test recipes
use the commands above.

```sh
"$KIT/.execute/djinn.an" inspect --project "$PWD"
"$KIT/.execute/djinn.an" check --project "$PWD"
"$KIT/.execute/djinn.an" package --project "$PWD"
```

The initial commit preserves the exact [original source tree](https://github.com/exec-software/exec-anomalous/tree/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/vessels/anomalous-linux-veil).
Earlier changes remain in the [Anomalous history](https://github.com/exec-software/exec-anomalous/commits/bf6f6efb24af3ba1030d6426e3b54ba278bbeab0/vessels/anomalous-linux-veil).
