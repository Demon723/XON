#!/usr/bin/env bash
# Build XonCore.xcframework (iOS device + simulator) with Swift bindings.
#
# Prerequisites:
#   rustup target add aarch64-apple-ios aarch64-apple-ios-sim
#   Xcode command line tools
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CORE="$ROOT/xon-core"
BINDGEN_PKG="$ROOT/uniffi-bindgen-runner"
BINDGEN_BIN="$BINDGEN_PKG/target/release/xon-uniffi-bindgen"
WORK="$ROOT/build/xon-core"
FFW_DIR="$ROOT/xon-ios/Vendor"
SWIFT_OUT="$ROOT/xon-ios/Sources/XonCoreFFI"

DEVICE_TARGET="aarch64-apple-ios"
SIM_TARGET="aarch64-apple-ios-sim"

echo "==> Building xon_core (device: $DEVICE_TARGET)"
cargo build --release --features ffi --target "$DEVICE_TARGET" --manifest-path "$CORE/Cargo.toml"

echo "==> Building xon_core (simulator: $SIM_TARGET)"
cargo build --release --features ffi --target "$SIM_TARGET" --manifest-path "$CORE/Cargo.toml"

echo "==> Building uniffi-bindgen runner"
cargo build --release --manifest-path "$BINDGEN_PKG/Cargo.toml"

rm -rf "$WORK"
mkdir -p "$WORK/bindings-device" "$WORK/bindings-sim" "$WORK/headers"

echo "==> Generating Swift bindings (device library)"
(cd "$CORE" && "$BINDGEN_BIN" "$CORE/target/$DEVICE_TARGET/release/libxon_core.dylib" "$WORK/bindings-device")

echo "==> Generating Swift bindings (simulator library)"
(cd "$CORE" && "$BINDGEN_BIN" "$CORE/target/$SIM_TARGET/release/libxon_core.dylib" "$WORK/bindings-sim")

# The Swift sources/modulemap are identical across slices; keep the device set.
cp "$WORK/bindings-device/xon_core.swift" "$WORK/headers/" 2>/dev/null || true
mkdir -p "$SWIFT_OUT"
cp "$WORK/bindings-device/xon_core.swift" "$SWIFT_OUT/xon_core.swift"
cp "$WORK/bindings-device/xon_coreFFI.h" "$WORK/headers/xon_coreFFI.h"
# UniFFI emits `framework module xon_core` (meant for .framework slices), but
# we package static libraries and the generated Swift does `import xon_coreFFI`.
# Emit a plain clang module with the FFI name instead.
cat > "$WORK/headers/module.modulemap" <<'EOF'
module xon_coreFFI {
    header "xon_coreFFI.h"
    export *
    use "Darwin"
    use "_Builtin_stdbool"
    use "_Builtin_stdint"
}
EOF

# Static-library slices for the XCFramework.
DEVICE_LIB="$CORE/target/$DEVICE_TARGET/release/libxon_core.a"
SIM_LIB="$CORE/target/$SIM_TARGET/release/libxon_core.a"

rm -rf "$FFW_DIR/XonCore.xcframework"
mkdir -p "$FFW_DIR"

echo "==> Creating XonCore.xcframework"
xcodebuild -create-xcframework \
    -library "$DEVICE_LIB" -headers "$WORK/headers" \
    -library "$SIM_LIB" -headers "$WORK/headers" \
    -output "$FFW_DIR/XonCore.xcframework"

echo "==> Done: $FFW_DIR/XonCore.xcframework"
echo "    Swift bindings: $SWIFT_OUT/xon_core.swift"

# Stamp build identity into the app target (About & Security screen).
GIT_SHA="$(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo unknown)"
GIT_DIRTY="$(git -C "$ROOT" status --porcelain 2>/dev/null | head -1 | grep -q . && echo true || echo false)"
RUSTC_VER="$(rustc --version 2>/dev/null | awk '{print $2}' || echo unknown)"
CORE_VER="$(grep -m1 '^version' "$CORE/Cargo.toml" | sed 's/.*"\(.*\)"/\1/')"
cat > "$ROOT/xon-ios/XONSigner/BuildInfo.swift" <<EOF
import Foundation

/// Build-time identity stamped by scripts/build-ios.sh.
/// Regenerated on every \`./scripts/build-ios.sh\` run; the checked-in
/// defaults keep plain \`xcodebuild\` invocations working.
enum BuildInfo {
    static let gitCommit: String = "$GIT_SHA"
    static let gitDirty: Bool = $GIT_DIRTY
    static let rustcVersion: String = "$RUSTC_VER"
    static let xonCoreVersion: String = "$CORE_VER"
}
EOF
echo "    BuildInfo: commit=$GIT_SHA rustc=$RUSTC_VER core=$CORE_VER"
