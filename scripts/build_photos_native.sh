#!/usr/bin/env bash
# Build both ABIs from Cargo.lock. Only completed outputs are copied into Gradle's generated dir.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root/rust-core"
: "${ANDROID_NDK_HOME:?Set ANDROID_NDK_HOME to the installed NDK 28.2.13676358}"
grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*28\.2\.13676358[[:space:]]*$' "$ANDROID_NDK_HOME/source.properties"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
for arch in aarch64 x86_64; do
  target="$arch-linux-android"
  rustup target add "$target"
  cargo ndk -p 29 -t "$target" build --release --locked -p icloud-jni
done
out="$root/android-suite/photos/build/generated/photos-jni"
for pair in 'arm64-v8a aarch64' 'x86_64 x86_64'; do
  read -r abi arch <<< "$pair"
  install -m 0644 -D "target/$arch-linux-android/release/libicloud_jni.so" "$out/$abi/libicloud_jni.so"
done
