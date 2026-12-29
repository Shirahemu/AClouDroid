#!/usr/bin/env bash
# Build only from the pinned workspace. Exact offlineDebug synthetic/production separation.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
: "${ANDROID_NDK_HOME:?Set the pinned Android NDK path}"
grep -Eq '^Pkg.Revision[[:space:]]*=[[:space:]]*28\.2\.13676358[[:space:]]*
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cd "$root/rust-core"
# Completely different target dirs avoid accidental reuse of fixture-enabled artifacts by production.
build="$root/rust-core/target/stage3"
for arch in aarch64 x86_64; do
  target="$arch-linux-android"
  rustup target add "$target"
  CARGO_TARGET_DIR="$build/production" cargo ndk -p 29 -t "$target" build --release --locked -p icloud-jni --no-default-features
  CARGO_TARGET_DIR="$build/fixture" cargo ndk -p 29 -t "$target" build --release --locked -p icloud-jni --no-default-features --features stage3-fixture
done
for app in photos drive notes calendar contacts reminders; do
  for variant in offlineDebug offlineRelease liveDebug liveRelease; do
    flavor=production
    if [ "$variant" = offlineDebug ]; then flavor=fixture; fi
    out="$root/android-suite/$app/build/generated/$app-jni/$variant"
    for pair in 'arm64-v8a aarch64' 'x86_64 x86_64'; do
      read -r abi arch <<< "$pair"
      src="$build/$flavor/$arch-linux-android/release/libicloud_jni.so"
      test -s "$src"
      install -m 0644 -D "$src" "$out/$abi/libicloud_jni.so"
      cmp "$src" "$out/$abi/libicloud_jni.so"
    done
  done
done
 "$ANDROID_NDK_HOME/source.properties" || { echo "Pinned NDK mismatch"; exit 1; }
cd "$root/rust-core"
rustc --version | tee /dev/stderr | grep -E '^rustc 1\.101\.0 ' || { echo "Pinned Rust compiler mismatch"; exit 1; }
cargo --version | tee /dev/stderr | grep -E '^cargo 1\.101\.0 ' || { echo "Pinned Cargo mismatch"; exit 1; }
cargo ndk --version 2>&1 | tee /dev/stderr | grep -E '3\.5\.4' || { echo "Pinned cargo-ndk mismatch"; exit 1; }
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
export CARGO_TARGET_X86_64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384"
cd "$root/rust-core"
# Completely different target dirs avoid accidental reuse of fixture-enabled artifacts by production.
build="$root/rust-core/target/stage3"
for arch in aarch64 x86_64; do
  target="$arch-linux-android"
  rustup target add "$target"
  CARGO_TARGET_DIR="$build/production" cargo ndk -p 29 -t "$target" build --release --locked -p icloud-jni --no-default-features
  CARGO_TARGET_DIR="$build/fixture" cargo ndk -p 29 -t "$target" build --release --locked -p icloud-jni --no-default-features --features stage3-fixture
done
for app in photos drive notes calendar contacts reminders; do
  for variant in offlineDebug offlineRelease liveDebug liveRelease; do
    flavor=production
    if [ "$variant" = offlineDebug ]; then flavor=fixture; fi
    out="$root/android-suite/$app/build/generated/$app-jni/$variant"
    for pair in 'arm64-v8a aarch64' 'x86_64 x86_64'; do
      read -r abi arch <<< "$pair"
      src="$build/$flavor/$arch-linux-android/release/libicloud_jni.so"
      test -s "$src"
      install -m 0644 -D "$src" "$out/$abi/libicloud_jni.so"
      cmp "$src" "$out/$abi/libicloud_jni.so"
    done
  done
done
