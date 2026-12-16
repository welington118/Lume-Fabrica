# Linux desktop starter — GTK 4 / C

Minimal GTK 4 desktop starter for Linux. GTK is a native Linux UI stack; it is not the Windows or Android template.

## Requirements
- Linux host/runner with a C compiler, CMake and pkg-config.
- GTK 4 development headers and libraries.

## Build
```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build --parallel
```

## Validation status
Template scaffold only. No Linux build or runtime test has been executed by this change. Validate on each declared distribution and desktop environment before marking it supported.
