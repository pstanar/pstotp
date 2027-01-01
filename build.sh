#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT="$SCRIPT_DIR/src/Server.Api/PsTotp.Server.Api.csproj"
SPA_DIR="$SCRIPT_DIR/client/web"
OUT_DIR="$SCRIPT_DIR/publish"
CONFIG="Release"

RIDS=("win-x64" "linux-x64" "osx-arm64")

# The git and dotnet tool calls work on the current directory.
cd "$SCRIPT_DIR"

# Windows has no executable bit, so Git Bash's tar would pack a server that Linux
# and macOS refuse to start. The tar on macOS doesn't know the option or need it.
TAR_MODE=''
case "$(uname -s)" in MINGW*|MSYS*) TAR_MODE='--mode=a+rx' ;; esac

# Version from nearest git tag (fallback 0.0.0) + commits since tag + short SHA.
# Only a clean checkout of the tag itself gets the bare version as its label,
# which names the archives, the APK and the image.
VERSION=$(git describe --tags --abbrev=0 2>/dev/null | sed 's/^v//' || echo "0.0.0")
BUILD=$(git describe --tags --long 2>/dev/null | sed 's/.*-\([0-9]*\)-g.*/\1/' || echo "0")
SHA=$(git rev-parse --short HEAD)
VERSION_SHA="g${SHA}"
if [[ "$BUILD" == '0' ]]; then
    VERSION_LABEL="$VERSION"
else
    VERSION_LABEL="${VERSION}.${BUILD}"
fi
if ! git diff --quiet HEAD; then
    VERSION_LABEL="${VERSION_LABEL}-dirty"
fi
echo "Version: ${VERSION_LABEL}+${VERSION_SHA}"

# The Android APK, if an SDK is configured. It is signed with the private release
# key; ANDROID_DEBUG_APK=1 builds a debug APK instead, which needs no key and is
# not for release. All of it is settled here, so that a build with a missing or
# mistyped key stops before anything is removed or built.
ANDROID_SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
ANDROID_DIR="$SCRIPT_DIR/client/android"
# Taken out of the environment, so that only the Gradle call below sees it.
KEYSTORE_PASSWORD="${PSTOTP_KEYSTORE_PASSWORD:-}"
unset PSTOTP_KEYSTORE_PASSWORD
if [[ "${ANDROID_DEBUG_APK:-}" == '1' ]]; then
    KEYSTORE_PASSWORD=''
    APK_TASK=':app:assembleDebug'
    APK_SRC="$ANDROID_DIR/app/build/outputs/apk/debug/app-debug.apk"
    APK_DST="$OUT_DIR/pstotp-${VERSION_LABEL}-android-debug.apk"
else
    APK_TASK=':app:signReleaseApk'
    APK_SRC="$ANDROID_DIR/app/build/outputs/apk/release/app-release.apk"
    APK_DST="$OUT_DIR/pstotp-${VERSION_LABEL}-android.apk"
    if [[ -n "$ANDROID_SDK" ]]; then
        if [[ -z "${PSTOTP_KEYSTORE:-}" || -z "$KEYSTORE_PASSWORD" ]]; then
            echo "ERROR: set PSTOTP_KEYSTORE and PSTOTP_KEYSTORE_PASSWORD to sign the Android APK,"
            echo "       or ANDROID_DEBUG_APK=1 to build a debug APK instead."
            exit 1
        fi
        if [[ "$PSTOTP_KEYSTORE" != /* && "$PSTOTP_KEYSTORE" != [A-Za-z]:* ]] || [[ ! -f "$PSTOTP_KEYSTORE" ]]; then
            echo "ERROR: PSTOTP_KEYSTORE must be the absolute path of the keystore file."
            exit 1
        fi
    fi
fi

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

# OpenAPI export stale-check.
#
# Regenerate docs/openapi.json from the live endpoint metadata and fail
# the build if it differs from what's committed — keeps integrators
# from reading a stale schema. PSTOTP_OPENAPI_EXPORT=1 short-circuits
# DB-touching startup so the dotnet-getdocument child process can boot
# the host without a reachable database (see App.cs).
echo "=== Checking OpenAPI schema (docs/openapi.json) ==="
PSTOTP_OPENAPI_EXPORT=1 dotnet build "$PROJECT" -c "$CONFIG" -p:GenerateOpenApi=true -p:SkipSpa=true --nologo -v q
if ! git diff --quiet --exit-code "$SCRIPT_DIR/docs/openapi.json"; then
    echo ""
    echo "ERROR: docs/openapi.json is out of date."
    echo "       Regenerated schema differs from the committed copy."
    echo "       Review the diff and commit the new openapi.json."
    exit 1
fi
echo "    docs/openapi.json up to date."

# Build SPA once — all publishes reuse wwwroot
echo "=== Building SPA ==="
(cd "$SPA_DIR" && npm ci && VITE_APP_VERSION="${VERSION_LABEL}+${VERSION_SHA}" npm run build:deploy)

# Third-party licenses — machine-readable manifests for all dependencies
# bundled into release artifacts. Shipping these satisfies the attribution
# clauses most of our transitive dependencies (MIT / BSD / Apache / MPL / …)
# require when you redistribute binaries.
echo ""
echo "=== Generating third-party license manifests ==="
LICENSES_DIR="$OUT_DIR/licenses"
mkdir -p "$LICENSES_DIR/nuget" "$LICENSES_DIR/npm"

# NuGet dependencies, transitive included, via the local tool manifest.
# dotnet-project-licenses doesn't parse .slnx yet, so we point it at the
# src folder; it walks project files from there. It also writes one
# format per invocation, so we call it twice.
#
# dotnet-project-licenses targets net7.0; DOTNET_ROLL_FORWARD=LatestMajor
# lets the .NET 10 host run it without a separate runtime installation.
dotnet tool restore
dotnet restore "$SCRIPT_DIR/PsTotp.slnx"
LICENSE_COMMON=(--input "$SCRIPT_DIR/src" --include-transitive --unique \
    --output-directory "$LICENSES_DIR/nuget")
DOTNET_ROLL_FORWARD=LatestMajor dotnet dotnet-project-licenses "${LICENSE_COMMON[@]}" --json
DOTNET_ROLL_FORWARD=LatestMajor dotnet dotnet-project-licenses "${LICENSE_COMMON[@]}" --md

# npm dependencies (production only — devDependencies aren't shipped).
(cd "$SPA_DIR" && npx --no-install license-checker --production --relativeModulePath --relativeLicensePath --json \
    --out "$LICENSES_DIR/npm/licenses.json")
(cd "$SPA_DIR" && npx --no-install license-checker --production --markdown \
    --out "$LICENSES_DIR/npm/licenses.md")

cat > "$LICENSES_DIR/README.md" <<EOF
# Third-party licenses

This directory lists every third-party dependency baked into the shipped
artifact and the license each one is distributed under. It is machine-
generated at release time and exists to satisfy the attribution
requirements of MIT / BSD / Apache / MPL / etc. dependencies.

- \`nuget/licenses.md\` / \`nuget/licenses.json\` — NuGet packages
  (transitive included, deduped) pulled in by the .NET server.
- \`npm/licenses.md\` / \`npm/licenses.json\` — npm production
  dependencies pulled in by the web client.

PsTotp itself is licensed under Apache 2.0 — see \`/LICENSE\`.

Generated from commit $SHA on $(date -u +%Y-%m-%d).
EOF

# Docker image.
#
# Skipped when SKIP_DOCKER_IMAGE is set — the usual case when build.sh
# runs *inside* a container (Dockerfile.build), because building an
# image from within a container needs Docker-in-Docker or a socket mount
# and the server image is trivially built by the host afterwards.
if [ -n "${SKIP_DOCKER_IMAGE:-}" ]; then
    echo ""
    echo "=== Skipping server Docker image (SKIP_DOCKER_IMAGE set) ==="
else
    echo ""
    echo "=== Building Docker image ==="
    docker build --pull --build-arg APP_VERSION="${VERSION_LABEL}+${VERSION_SHA}" -t pstotp -t "pstotp:$VERSION_LABEL" "$SCRIPT_DIR"
fi

# Platform publishes
for RID in "${RIDS[@]}"; do
    for SELF_CONTAINED in true false; do
        if [ "$SELF_CONTAINED" = "true" ]; then
            LABEL="self-contained"
        else
            LABEL="framework-dependent"
        fi

        NAME="pstotp-${VERSION_LABEL}-${RID}-${LABEL}"
        echo ""
        echo "=== Publishing $NAME ==="

        dotnet publish "$PROJECT" \
            -c "$CONFIG" \
            -r "$RID" \
            --self-contained "$SELF_CONTAINED" \
            -p:SkipSpa=true \
            -p:Version="$VERSION" \
            -p:FileVersion="$VERSION.$BUILD" \
            -p:InformationalVersion="$VERSION_LABEL" \
            -p:SourceRevisionId="$VERSION_SHA" \
            -o "$OUT_DIR/$NAME"

        # Ship the third-party license manifests inside each archive so
        # redistribution satisfies attribution requirements out of the box.
        cp -R "$LICENSES_DIR" "$OUT_DIR/$NAME/licenses"
        cp "$SCRIPT_DIR/LICENSE" "$OUT_DIR/$NAME/LICENSE"

        # Archive: zip for Windows, tar.gz for Linux/macOS
        echo "    Archiving $NAME..."
        if [[ "$RID" == win-* ]] && command -v zip &>/dev/null; then
            (cd "$OUT_DIR" && zip -qr "$NAME.zip" "$NAME")
        else
            tar $TAR_MODE -czf "$OUT_DIR/$NAME.tar.gz" -C "$OUT_DIR" "$NAME"
        fi

        rm -rf "$OUT_DIR/$NAME"
    done
done

# Android APK.
#
# Requires an Android SDK plus a JDK 17+; what is built was settled near the top.
# If the SDK isn't configured we skip the step rather than fail, so server-only
# build hosts still work.
if [[ -n "$ANDROID_SDK" ]]; then
    echo ""
    echo "=== Building Android APK ==="
    # Gradle 9 + AGP 8.13 need JDK 17+. If the user hasn't set JAVA_HOME
    # we fall back to Android Studio's bundled JBR on the usual paths —
    # the common case for Android devs. We don't export it globally, just
    # for this subshell.
    if [ -z "${JAVA_HOME:-}" ]; then
        for candidate in \
            "/c/Program Files/Android/Android Studio/jbr" \
            "/Applications/Android Studio.app/Contents/jbr/Contents/Home" \
            "/opt/android-studio/jbr" \
            "$HOME/android-studio/jbr"; do
            if [ -d "$candidate" ]; then
                export JAVA_HOME="$candidate"
                echo "    Using Android Studio JBR: $JAVA_HOME"
                break
            fi
        done
    fi

    (cd "$ANDROID_DIR" && PSTOTP_KEYSTORE_PASSWORD="$KEYSTORE_PASSWORD" ./gradlew --no-daemon "$APK_TASK")
    cp "$APK_SRC" "$APK_DST"
    echo "    $APK_DST"
else
    echo ""
    echo "=== Skipping Android APK (ANDROID_HOME / ANDROID_SDK_ROOT not set) ==="
fi

# SHA-256 checksums
echo ""
echo "=== Generating checksums ==="
(cd "$OUT_DIR" && sha256sum pstotp-* > SHA256SUMS)
cat "$OUT_DIR/SHA256SUMS"

echo ""
echo "=== Done ==="
if [ -z "${SKIP_DOCKER_IMAGE:-}" ]; then
    echo "Docker image: pstotp:latest"
fi
echo "Archives + checksums in $OUT_DIR/"
