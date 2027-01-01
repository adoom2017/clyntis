#!/usr/bin/env bash
set -euo pipefail

workspace=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
configuration=debug
skip_apk=false
install_apk=false
ndk_path=${ANDROID_NDK_HOME:-}
app_version=${CLYNTIS_APP_VERSION:-}
build_number=${CLYNTIS_BUILD_NUMBER:-}

usage() {
    cat >&2 <<'EOF'
Usage: bash scripts/build-android.sh [--release] [--skip-apk] [--install] [--ndk PATH] [--app-version X.Y.Z] [--build-number N]
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --release) configuration=release ;;
        --skip-apk) skip_apk=true ;;
        --install) install_apk=true ;;
        --ndk)
            [[ $# -ge 2 ]] || { usage; exit 2; }
            ndk_path=$2
            shift
            ;;
        --app-version)
            [[ $# -ge 2 ]] || { usage; exit 2; }
            app_version=$2
            shift
            ;;
        --build-number)
            [[ $# -ge 2 ]] || { usage; exit 2; }
            build_number=$2
            shift
            ;;
        *)
            usage
            exit 2
            ;;
    esac
    shift
done

if [[ -n $app_version && ! $app_version =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
    printf 'App version must be X.Y.Z, for example 1.5.0.\n' >&2
    exit 2
fi
if [[ -n $build_number && ! $build_number =~ ^[1-9][0-9]*$ ]]; then
    printf 'Build number must be a positive integer, for example 17.\n' >&2
    exit 2
fi

if [[ -z ${ANDROID_HOME:-} ]]; then
    for candidate in "$HOME/Library/Android/sdk" "$HOME/Android/Sdk"; do
        if [[ -d $candidate ]]; then
            export ANDROID_HOME=$candidate
            break
        fi
    done
fi

if [[ -z ${ANDROID_HOME:-} || ! -d $ANDROID_HOME ]]; then
    printf 'ANDROID_HOME not found. Set ANDROID_HOME or install Android SDK in ~/Library/Android/sdk.\n' >&2
    exit 1
fi

if [[ -z $ndk_path ]]; then
    pinned="$ANDROID_HOME/ndk/27.0.12077973"
    if [[ -d $pinned ]]; then
        ndk_path=$pinned
    elif [[ -d "$ANDROID_HOME/ndk" ]]; then
        ndk_path=$(find "$ANDROID_HOME/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -n 1)
    fi
fi

if [[ -z $ndk_path || ! -d $ndk_path ]]; then
    printf 'Android NDK not found. Install ndk;27.0.12077973 or pass --ndk PATH.\n' >&2
    exit 1
fi
export ANDROID_NDK_HOME=$ndk_path

if [[ -d "/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home" ]]; then
    export JAVA_HOME="/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home"
    export PATH="$JAVA_HOME/bin:$PATH"
fi

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) host_tag=linux-x86_64 ;;
    Darwin-arm64|Darwin-x86_64) host_tag=darwin-x86_64 ;;
    *) printf 'Unsupported Android NDK host.\n' >&2; exit 1 ;;
esac

bin="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/$host_tag/bin"
export CC_aarch64_linux_android="$bin/aarch64-linux-android24-clang"
export CXX_aarch64_linux_android="$bin/aarch64-linux-android24-clang++"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$CC_aarch64_linux_android"
export AR_aarch64_linux_android="$bin/llvm-ar"
for tool in "$CC_aarch64_linux_android" "$CXX_aarch64_linux_android" "$AR_aarch64_linux_android"; do
    if [[ ! -f $tool ]]; then
        printf 'Missing Android NDK tool: %s\n' "$tool" >&2
        exit 1
    fi
done

target_dir=${CARGO_TARGET_DIR:-"$workspace/target"}
mkdir -p "$target_dir"
target_dir=$(cd "$target_dir" && pwd)

cargo_flags=(--locked --offline --target aarch64-linux-android --target-dir "$target_dir")
if [[ $configuration == release ]]; then
    cargo_flags+=(--release)
fi

cd "$workspace"
RUSTFLAGS="${RUSTFLAGS:-} -C link-arg=-Wl,-z,max-page-size=16384 -C link-arg=-Wl,-soname,libclyntis_ffi.so" \
    cargo build -p clyntis-ffi "${cargo_flags[@]}"

so_src="$target_dir/aarch64-linux-android/$configuration/libclyntis_ffi.so"
so_dst="$workspace/android/app/src/main/jniLibs/arm64-v8a/libclyntis_ffi.so"
mkdir -p "$(dirname "$so_dst")"
cp "$so_src" "$so_dst"
printf 'Copied %s -> %s\n' "$so_src" "$so_dst"

if [[ $skip_apk == true ]]; then
    exit 0
fi

gradle_props=()
if [[ -n $app_version ]]; then
    gradle_props+=("-PclyntisVersionName=$app_version")
fi
if [[ -n $build_number ]]; then
    gradle_props+=("-PclyntisVersionCode=$build_number")
fi

task=assembleDebug
apk_path="$workspace/android/app/build/outputs/apk/debug/app-debug.apk"
if [[ $configuration == release ]]; then
    task=assembleRelease
    apk_path="$workspace/android/app/build/outputs/apk/release/app-release.apk"
fi

cd "$workspace/android"
./gradlew "$task" ${gradle_props[@]+"${gradle_props[@]}"}
printf 'Android APK ready: %s\n' "$apk_path"

if [[ $install_apk == true ]]; then
    adb_bin="$ANDROID_HOME/platform-tools/adb"
    if [[ ! -x $adb_bin ]]; then
        adb_bin=$(command -v adb || true)
    fi
    if [[ -z $adb_bin ]]; then
        printf 'adb not found; skipping install.\n' >&2
        exit 1
    fi
    "$adb_bin" install -r "$apk_path"
fi
