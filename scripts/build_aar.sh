#!/usr/bin/env bash
set -eo pipefail

# Detect JAVA_HOME if not set
if [ -z "$JAVA_HOME" ]; then
    if [ -d "/Applications/Android Studio.app/Contents/jbr/Contents/Home" ]; then
        export JAVA_HOME="/Applications/Android Studio.app/Contents/jbr/Contents/Home"
    fi
fi

# Detect ANDROID_HOME / ANDROID_SDK_ROOT
if [ -z "$ANDROID_HOME" ]; then
    if [ -d "$HOME/Library/Android/sdk" ]; then
        export ANDROID_HOME="$HOME/Library/Android/sdk"
    fi
fi

# Detect ANDROID_NDK_HOME
if [ -z "$ANDROID_NDK_HOME" ]; then
    NDK_LATEST=$(ls -td "$ANDROID_HOME/ndk/"* 2>/dev/null | head -n 1 || true)
    if [ -n "$NDK_LATEST" ]; then
        export ANDROID_NDK_HOME="$NDK_LATEST"
    fi
fi

# Ensure Homebrew and Go bin are on PATH
export PATH="$JAVA_HOME/bin:/opt/homebrew/bin:$HOME/go/bin:$PATH"

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT="${1:-$PROJECT_ROOT/app/libs/icloudcore.aar}"
mkdir -p "$(dirname "$OUTPUT")"
if ! command -v go >/dev/null 2>&1; then
    echo "Go toolchain is required" >&2
    exit 1
fi
# Build the binder from the exact x/mobile version declared by go.mod.
cd "$PROJECT_ROOT/go-core"
go install golang.org/x/mobile/cmd/gomobile
go install golang.org/x/mobile/cmd/gobind
GOBIN_DIR="$(go env GOBIN)"
[ -n "$GOBIN_DIR" ] || GOBIN_DIR="$(go env GOPATH)/bin"
export PATH="$GOBIN_DIR:$PATH"

echo "==> Building Go core to AAR with gomobile..."
echo "    JAVA_HOME: $JAVA_HOME"
echo "    ANDROID_HOME: $ANDROID_HOME"
echo "    ANDROID_NDK_HOME: $ANDROID_NDK_HOME"

cd "$PROJECT_ROOT/go-core"
gomobile bind \
    -target=android \
    -androidapi 29 \
    -javapkg=com.getup \
    -o "$OUTPUT" \
    .

echo "==> Successfully generated $OUTPUT"
