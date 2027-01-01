#Requires -Version 7.4

$ErrorActionPreference = 'Stop'

$ScriptDir = $PSScriptRoot
$Project   = "$ScriptDir/src/Server.Api/PsTotp.Server.Api.csproj"
$SpaDir    = "$ScriptDir/client/web"
$OutDir    = "$ScriptDir/publish"
$Config    = 'Release'

$Rids = @('win-x64', 'linux-x64', 'osx-arm64')

# The git and dotnet tool calls work on the current directory. It is the caller's
# too, so it is put back at the end or on failure.
Push-Location $ScriptDir

# Pack a folder as .tar.gz. Windows has no executable bit, so its tar would pack a
# server that Linux and macOS refuse to start; here the modes are set explicitly.
function New-TarGz([string]$Folder, [string]$Destination) {
    $executables = 'PsTotp.Server.Api', 'createdump'
    $root = Split-Path $Folder -Leaf
    $gzip = [IO.Compression.GZipStream]::new([IO.File]::Create($Destination), [IO.Compression.CompressionLevel]::Optimal)
    $tar = [Formats.Tar.TarWriter]::new($gzip)
    try {
        foreach ($file in Get-ChildItem $Folder -Recurse -File -Force) {
            $path = [IO.Path]::GetRelativePath($Folder, $file.FullName).Replace('\', '/')
            $entry = [Formats.Tar.PaxTarEntry]::new('RegularFile', "$root/$path")
            $entry.Mode = [IO.UnixFileMode][Convert]::ToInt32(($path -cin $executables ? '755' : '644'), 8)
            $entry.ModificationTime = $file.LastWriteTimeUtc
            $entry.DataStream = [IO.File]::OpenRead($file.FullName)
            try { $tar.WriteEntry($entry) } finally { $entry.DataStream.Dispose() }
        }
    } finally {
        $tar.Dispose()
        $gzip.Dispose()
    }
}

# Version from nearest git tag (fallback 0.0.0) + commits since tag + short SHA.
# Only a clean checkout of the tag itself gets the bare version as its label,
# which names the archives, the APK and the image.
$Version = git describe --tags --abbrev=0 2>$null
if ($LASTEXITCODE -ne 0 -or -not $Version) { $Version = '0.0.0' }
$Version = $Version -replace '^v', ''
$Long = git describe --tags --long 2>$null
if ($Long -match '-(\d+)-g') { $Build = $Matches[1] } else { $Build = '0' }
$VersionLabel = if ($Build -eq '0') { $Version } else { "$Version.$Build" }
git diff --quiet HEAD
if ($LASTEXITCODE -ne 0) { $VersionLabel = "$VersionLabel-dirty" }

# From here on a failing tool stops the build, as `set -e` does in build.sh.
# ErrorActionPreference alone does not cover native commands. The git calls above
# stay outside: their exit code is an answer (no tag yet, uncommitted changes).
$PSNativeCommandUseErrorActionPreference = $true

$Sha = git rev-parse --short HEAD
$VersionSha = "g$Sha"
Write-Host "Version: $VersionLabel+$VersionSha"

# The Android APK, if an SDK is configured. It is signed with the private release
# key; ANDROID_DEBUG_APK=1 builds a debug APK instead, which needs no key and is
# not for release. All of it is settled here, so that a build with a missing or
# mistyped key stops before anything is removed or built.
$AndroidSdk = $env:ANDROID_HOME ? $env:ANDROID_HOME : $env:ANDROID_SDK_ROOT
$AndroidDir = "$ScriptDir/client/android"
$KeystorePassword = $env:PSTOTP_KEYSTORE_PASSWORD
if ($env:ANDROID_DEBUG_APK -eq '1') {
    $ApkTask = ':app:assembleDebug'
    $ApkSrc = "$AndroidDir/app/build/outputs/apk/debug/app-debug.apk"
    $ApkDst = "$OutDir/pstotp-$VersionLabel-android-debug.apk"
} else {
    $ApkTask = ':app:signReleaseApk'
    $ApkSrc = "$AndroidDir/app/build/outputs/apk/release/app-release.apk"
    $ApkDst = "$OutDir/pstotp-$VersionLabel-android.apk"
    if ($AndroidSdk) {
        if (-not ($env:PSTOTP_KEYSTORE -and $KeystorePassword)) {
            throw 'Set PSTOTP_KEYSTORE and PSTOTP_KEYSTORE_PASSWORD to sign the Android APK, or ANDROID_DEBUG_APK=1 to build a debug APK instead.'
        }
        if (-not ([IO.Path]::IsPathFullyQualified($env:PSTOTP_KEYSTORE) -and (Test-Path -LiteralPath $env:PSTOTP_KEYSTORE -PathType Leaf))) {
            throw 'PSTOTP_KEYSTORE must be the absolute path of the keystore file.'
        }
    }
}

# Taken out of the environment, so that only the Gradle call below sees it. The
# environment is the caller's too, so it is put back at the end or on failure.
Remove-Item Env:PSTOTP_KEYSTORE_PASSWORD -ErrorAction Ignore
trap {
    Pop-Location
    if ($KeystorePassword) { $env:PSTOTP_KEYSTORE_PASSWORD = $KeystorePassword }
    break
}

if (Test-Path $OutDir) { Remove-Item $OutDir -Recurse -Force }
New-Item $OutDir -ItemType Directory | Out-Null

# OpenAPI export stale-check.
#
# Regenerate docs/openapi.json from the live endpoint metadata and fail
# the build if it differs from what's committed — keeps integrators
# from reading a stale schema. PSTOTP_OPENAPI_EXPORT=1 short-circuits
# DB-touching startup so the dotnet-getdocument child process can boot
# the host without a reachable database (see App.cs).
Write-Host "=== Checking OpenAPI schema (docs/openapi.json) ==="
$env:PSTOTP_OPENAPI_EXPORT = '1'
try {
    dotnet build $Project -c $Config -p:GenerateOpenApi=true -p:SkipSpa=true --nologo -v q
} finally {
    Remove-Item Env:\PSTOTP_OPENAPI_EXPORT -ErrorAction SilentlyContinue
}
# A difference is an answer here, not a failure, so report it ourselves.
& {
    $PSNativeCommandUseErrorActionPreference = $false
    git diff --quiet --exit-code -- "$ScriptDir/docs/openapi.json"
}
if ($LASTEXITCODE -ne 0) {
    throw 'docs/openapi.json is out of date: the regenerated schema differs from the committed copy. Review the diff and commit the new openapi.json.'
}
Write-Host "    docs/openapi.json up to date."

# Build SPA once — all publishes reuse wwwroot
Write-Host "`n=== Building SPA ==="
Push-Location $SpaDir
try {
    npm ci
    $env:VITE_APP_VERSION = "$VersionLabel+$VersionSha"
    npm run build:deploy
} finally {
    Remove-Item Env:\VITE_APP_VERSION -ErrorAction SilentlyContinue
    Pop-Location
}

# Third-party licenses — machine-readable manifests for all dependencies
# bundled into release artifacts. Shipping these satisfies the attribution
# clauses most of our transitive dependencies (MIT / BSD / Apache / MPL / …)
# require when you redistribute binaries.
Write-Host "`n=== Generating third-party license manifests ==="
$LicensesDir = "$OutDir/licenses"
New-Item "$LicensesDir/nuget" -ItemType Directory -Force | Out-Null
New-Item "$LicensesDir/npm"   -ItemType Directory -Force | Out-Null

# NuGet dependencies, transitive included, via the local tool manifest.
# dotnet-project-licenses doesn't parse .slnx yet, so we point it at the
# src folder; it walks project files from there. It also writes one
# format per invocation, so we call it twice.
#
# dotnet-project-licenses targets net7.0; DOTNET_ROLL_FORWARD=LatestMajor
# lets the .NET 10 host run it without a separate runtime installation.
dotnet tool restore
dotnet restore "$ScriptDir/PsTotp.slnx"
$LicenseCommon = @(
    '--input', "$ScriptDir/src",
    '--include-transitive',
    '--unique',
    '--output-directory', "$LicensesDir/nuget"
)
$env:DOTNET_ROLL_FORWARD = 'LatestMajor'
try {
    dotnet dotnet-project-licenses @LicenseCommon --json
    dotnet dotnet-project-licenses @LicenseCommon --md
} finally {
    Remove-Item Env:\DOTNET_ROLL_FORWARD -ErrorAction SilentlyContinue
}

# npm dependencies (production only — devDependencies aren't shipped).
Push-Location $SpaDir
try {
    npx --no-install license-checker --production --relativeModulePath --relativeLicensePath --json `
        --out "$LicensesDir/npm/licenses.json"
    npx --no-install license-checker --production --markdown `
        --out "$LicensesDir/npm/licenses.md"
} finally {
    Pop-Location
}

$Today = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$ReadmeContent = @"
# Third-party licenses

This directory lists every third-party dependency baked into the shipped
artifact and the license each one is distributed under. It is machine-
generated at release time and exists to satisfy the attribution
requirements of MIT / BSD / Apache / MPL / etc. dependencies.

- ``nuget/licenses.md`` / ``nuget/licenses.json`` — NuGet packages
  (transitive included, deduped) pulled in by the .NET server.
- ``npm/licenses.md`` / ``npm/licenses.json`` — npm production
  dependencies pulled in by the web client.

PsTotp itself is licensed under Apache 2.0 — see ``/LICENSE``.

Generated from commit $Sha on $Today.
"@
Set-Content -Path "$LicensesDir/README.md" -Value $ReadmeContent

# Docker image.
#
# Skipped when SKIP_DOCKER_IMAGE is set — the usual case when build.sh
# runs inside a container (Dockerfile.build) and the server image is
# produced separately by the host.
if ($env:SKIP_DOCKER_IMAGE) {
    Write-Host "`n=== Skipping server Docker image (SKIP_DOCKER_IMAGE set) ==="
} else {
    Write-Host "`n=== Building Docker image ==="
    docker build --pull --build-arg "APP_VERSION=$VersionLabel+$VersionSha" -t pstotp -t "pstotp:$VersionLabel" $ScriptDir
}

# Platform publishes
foreach ($Rid in $Rids) {
    foreach ($SelfContained in @($true, $false)) {
        if ($SelfContained) { $Label = 'self-contained' } else { $Label = 'framework-dependent' }

        $Name = "pstotp-$VersionLabel-$Rid-$Label"
        Write-Host "`n=== Publishing $Name ==="

        dotnet publish $Project `
            -c $Config `
            -r $Rid `
            --self-contained $SelfContained `
            -p:SkipSpa=true `
            "-p:Version=$Version" `
            "-p:FileVersion=$Version.$Build" `
            "-p:InformationalVersion=$VersionLabel" `
            "-p:SourceRevisionId=$VersionSha" `
            -o "$OutDir/$Name"

        # Ship the third-party license manifests inside each archive so
        # redistribution satisfies attribution requirements out of the box.
        Copy-Item -Recurse $LicensesDir "$OutDir/$Name/licenses"
        Copy-Item "$ScriptDir/LICENSE" "$OutDir/$Name/LICENSE"

        # Archive: zip for Windows, tar.gz for Linux/macOS
        Write-Host "    Archiving $Name..."
        if ($Rid.StartsWith('win-')) {
            Compress-Archive -Path "$OutDir/$Name" -DestinationPath "$OutDir/$Name.zip"
        } else {
            New-TarGz "$OutDir/$Name" "$OutDir/$Name.tar.gz"
        }

        Remove-Item "$OutDir/$Name" -Recurse -Force
    }
}

# Android APK.
#
# Requires an Android SDK plus a JDK 17+; what is built was settled near the top.
# If the SDK isn't configured we skip the step rather than fail, so server-only
# build hosts still work.
if ($AndroidSdk) {
    Write-Host "`n=== Building Android APK ==="

    # Gradle 9 + AGP 8.13 need JDK 17+. If the user hasn't set JAVA_HOME
    # we fall back to Android Studio's bundled JBR on the usual paths —
    # the common case for Android devs.
    if (-not $env:JAVA_HOME) {
        $candidates = if ($IsWindows) {
            @('C:/Program Files/Android/Android Studio/jbr')
        } else {
            @(
                '/Applications/Android Studio.app/Contents/jbr/Contents/Home',
                '/opt/android-studio/jbr',
                "$HOME/android-studio/jbr"
            )
        }
        foreach ($candidate in $candidates) {
            if (Test-Path $candidate) {
                $env:JAVA_HOME = $candidate
                Write-Host "    Using Android Studio JBR: $env:JAVA_HOME"
                break
            }
        }
    }

    $gradlew = if ($IsWindows) { "$AndroidDir/gradlew.bat" } else { "$AndroidDir/gradlew" }
    Push-Location $AndroidDir
    try {
        if ($env:ANDROID_DEBUG_APK -ne '1') { $env:PSTOTP_KEYSTORE_PASSWORD = $KeystorePassword }
        & $gradlew --no-daemon $ApkTask
    } finally {
        Remove-Item Env:PSTOTP_KEYSTORE_PASSWORD -ErrorAction Ignore
        Pop-Location
    }
    Copy-Item $ApkSrc $ApkDst
    Write-Host "    $ApkDst"
} else {
    Write-Host "`n=== Skipping Android APK (ANDROID_HOME / ANDROID_SDK_ROOT not set) ==="
}

# SHA-256 checksums
Write-Host "`n=== Generating checksums ==="
$archives = Get-ChildItem "$OutDir/pstotp-*"
$checksums = foreach ($file in $archives) {
    $hash = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    "$hash  $($file.Name)"
}
# LF line ends on Windows too, for the tools that check it.
($checksums -join "`n") + "`n" | Set-Content "$OutDir/SHA256SUMS" -NoNewline
$checksums | Write-Host

Write-Host "`n=== Done ==="
if (-not $env:SKIP_DOCKER_IMAGE) {
    Write-Host "Docker image: pstotp:latest"
}
Write-Host "Archives + checksums in $OutDir/"

Pop-Location

if ($KeystorePassword) { $env:PSTOTP_KEYSTORE_PASSWORD = $KeystorePassword }
