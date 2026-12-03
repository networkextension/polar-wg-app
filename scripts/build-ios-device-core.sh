#!/bin/bash
# Build only the iOS device core. Never invokes a simulator SDK or target.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
BUILD=$ROOT/build/xcframework
SRC=$ROOT/src
CC=${CC:-cc}
AR=/usr/bin/ar
SWIFTC=${SWIFTC:-swiftc}
IOS_SDK=$(xcrun --sdk iphoneos --show-sdk-path)
CORE_SRCS=(
    "$SRC/wg_noise.c"
    "$SRC/wg_cookie.c"
    "$SRC/wg_crypto.c"
    "$SRC/wg_crypto_impl.c"
    "$SRC/allowedips.c"
    "$SRC/wg_session.c"
)


build_slice() {
    local slice_id=$1
    local arch=$2
    local swift_target=$3
    local sdk=$4
    local min_flag=$5
    local out=$6
    local objdir=$BUILD/$slice_id/$arch/obj
    mkdir -p "$objdir"
    local cflags="-std=c11 -O2 -Wall -Wextra -fPIC \
        -Wno-unused-parameter -Wno-pointer-sign \
        $min_flag \
        -isysroot $sdk \
        -DCOMPAT_NEED_BLAKE2S \
        -I$SRC/macos_stubs -I$SRC"

    echo "  [$slice_id/$arch] compiling C sources"
    local objs=()
    for src in "${CORE_SRCS[@]}"; do
        local name=$(basename "$src" .c)
        local obj="$objdir/$name.o"
        $CC $cflags -arch "$arch" -c "$src" -o "$obj"
        objs+=("$obj")
    done

    echo "  [$slice_id/$arch] compiling Swift bridge"
    local swift_lib="$objdir/libswift_crypto.a"
    $SWIFTC -target "$swift_target" \
            -sdk "$sdk" \
            -emit-library -static \
            -o "$swift_lib" \
            "$SRC/crypto_bridge.swift"

    # Unpack the swift .a so we can ar-merge everything into one archive.
    local tmpunpack=$objdir/swift_unpack
    mkdir -p "$tmpunpack"
    (cd "$tmpunpack" && $AR -x "$swift_lib")
    objs+=("$tmpunpack"/*.o)

    echo "  [$slice_id/$arch] archiving → $out"
    $AR rcs "$out" "${objs[@]}"
}


mkdir -p "$BUILD/ios-device/arm64"
build_slice ios-device arm64 arm64-apple-ios15.0 "$IOS_SDK" -miphoneos-version-min=15.0 "$BUILD/ios-device/arm64/libwg_combined.a"
FW="$BUILD/ios-device/WireGuardCore.framework"
mkdir -p "$FW/Headers" "$FW/Modules"
cp "$BUILD/ios-device/arm64/libwg_combined.a" "$FW/WireGuardCore"
cp "$SRC/wg_session.h" "$FW/Headers/"
cp "$ROOT/NetworkExtension/WireGuardKit/module.modulemap" "$FW/Modules/module.modulemap"
python3 - "$FW/Info.plist" <<'PYPLIST'
import plistlib,sys
with open(sys.argv[1],'wb') as f:
 plistlib.dump({'CFBundleDevelopmentRegion':'en','CFBundleExecutable':'WireGuardCore','CFBundleIdentifier':'com.change.wg.core','CFBundleInfoDictionaryVersion':'6.0','CFBundleName':'WireGuardCore','CFBundlePackageType':'FMWK','CFBundleShortVersionString':'0.1.0','CFBundleVersion':'1','MinimumOSVersion':'15.0','CFBundleSupportedPlatforms':['iPhoneOS']},f)
PYPLIST
# The output directory is confined to this isolated release worktree.
rm -rf "$BUILD/WireGuardCore.xcframework"
xcodebuild -create-xcframework -framework "$FW" -output "$BUILD/WireGuardCore.xcframework"
