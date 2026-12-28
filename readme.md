# anomalous-vessels-linux-veil

Linux compatibility service for guest processes. This unit mounts at `vessels/linux-veil` in
[Anomalous](https://github.com/exec-software/exec-anomalous).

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

Release `v1-rc.2` adds a thirteenth launch of the pinned Android 16
x86-64 linker. The twelfth launch still stops when Bionic requests
`mprotect(stack, 16384, PROT_NONE)`. The new launch checks that the
address belongs to the 48 KiB allocation just returned, proposes result
1 to exercise the refusal path, then completes the request with zero.
The kernel enforces the guard on the first four pages. The observer
checks the receipt, the projected pointer and the null second argument,
then leaves `sigaltstack` pending.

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
