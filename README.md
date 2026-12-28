# upx-unpacker

This unpacks [UPX](https://github.com/upx/upx) binaries for static analysis without running them.

- PE32 x86 EXEs and DLLs, UPX header v13
- NRV2E-LE32, filters `0` and `0x26`
- C++20, no external dependencies

## Build

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

## Usage

```sh
./build/upx-unpacker sample.dll out
```

Output directory must be new; prints load address and original entry point.

## Output

- `image.bin`: flat decompressed analysis data with code filter reversed, not a runnable PE
- `sections.tsv`: section layout
- `imports.tsv`: import slots, libraries, and symbols
