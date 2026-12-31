#!/bin/sh
# Clang driver for C build scripts and the Rust linker when targeting Apple Silicon from Linux.
set -eu
: "${SDKROOT:?Set SDKROOT to the absolute path of your MacOSX.sdk}"
exec clang --target="arm64-apple-macos${MACOSX_DEPLOYMENT_TARGET:-15.0}" \
    -isysroot "$SDKROOT" -fuse-ld=lld "$@"
