#!/usr/bin/env bash
# Build from reviewed source, no prebuilt library or cargo-ndk download.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
SDK=$1
DEST=$2
case "$(uname -s)" in Linux) host=linux-x86_64;; Darwin) host=darwin-x86_64;; *) echo "Unsupported NDK host" >&2; exit 1;; esac
NDK="$SDK/ndk/27.2.12479018/toolchains/llvm/prebuilt/$host/bin"
cd "$ROOT/rust-core"
for tuple in "arm64-v8a:aarch64-linux-android" "x86_64:x86_64-linux-android"; do
    abi=${tuple%:*}
    target=${tuple#*:}
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    rustc --edition=2024 --crate-name icloud_reminders --crate-type rlib -C opt-level=s -C panic=abort \
        --target "$target" crates/icloud-reminders/src/lib.rs -o "$tmp/libicloud_reminders.rlib"
    mkdir -p "$DEST/$abi"
    rustc --edition=2024 --crate-type cdylib --crate-name reminders_fixture \
        -C opt-level=s -C panic=abort -C strip=symbols \
        -C link-arg=-Wl,-z,max-page-size=16384 -C linker="$NDK/${target}29-clang" \
        --extern icloud_reminders="$tmp/libicloud_reminders.rlib" --target "$target" \
        "$ROOT/android-suite/reminders/native/bridge.rs" -o "$DEST/$abi/libreminders_fixture.so"
    rm -rf "$tmp"
    trap - EXIT
done
