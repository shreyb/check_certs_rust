# Quick build instructions

## AL9:

If you're on the same architecture and OS as the deployment environment (AlmaLinux 9 as of this writing), you can just do the standard:

```
cargo build --release
```

## Mac OS X

This tool was originally developed on Mac OS X, on an Apple M1 chip. I found that the easiest and most straightforward way to cross-compile wasn't using the various `cargo` `--target` flag values (since the compiled binary still didn't run), but to use [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild). The setup instructions were easy:

```
brew install zig
rustup target add x86_64-unknown-linux-gnu
```

Then, building the binary for x86_64 (the standard deployment environment here) was simply:

```
cargo zigbuild --release --target x86_64-unknown-linux-gnu
```

From the root of the repository, the built binary will be in `target/x86_64-unknown-linux-gnu/release/`.

