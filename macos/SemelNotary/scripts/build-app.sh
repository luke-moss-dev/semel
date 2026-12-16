#!/usr/bin/env bash
set -euo pipefail

# Deterministic build, packaging, signing, and notarization helper for SemelNotary.app
# and the companion Hardened Runtime `semel` CLI binary.
#
# Required environment variables:
#   SEMEL_TEAM_ID                10-character Apple Developer Team ID (e.g., A1B2C3D4E5)
#
# Optional release signing / notarization environment variables:
#   SEMEL_CODESIGN_IDENTITY      Developer ID Application certificate identity
#   SEMEL_PROVISIONING_PROFILE   Path to Developer ID provisioning profile for dev.semel.notary
#   SEMEL_NOTARY_PROFILE         Keychain profile name for `xcrun notarytool submit`
#   SEMEL_OUT_DIR                Output directory (default: <repo>/dist/macos)
#   SEMEL_DEV_APPLE_CERT         Set to 1 ONLY for local Apple Development cert testing (never for distribution)
#   SEMEL_BUILD_PROXY_FIXTURE    Set to 1 to also build (and sign if identity set) the dev.semel.proxy test fixture

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PKG_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${PKG_DIR}/../.." && pwd)"

TEAM_ID="${SEMEL_TEAM_ID:-}"
if [[ ! "${TEAM_ID}" =~ ^[A-Z0-9]{10}$ ]]; then
    echo "error: SEMEL_TEAM_ID must be set to a valid 10-character Apple Developer Team ID (got '${TEAM_ID}')." >&2
    exit 2
fi

DEV_APPLE_CERT="${SEMEL_DEV_APPLE_CERT:-0}"
SWIFT_EXTRA_FLAGS=()
GO_EXTRA_FLAGS=()
if [[ "${DEV_APPLE_CERT}" == "1" ]]; then
    if [[ -n "${SEMEL_NOTARY_PROFILE:-}" ]]; then
        echo "error: SEMEL_DEV_APPLE_CERT=1 cannot be combined with SEMEL_NOTARY_PROFILE (local Apple Development builds are never notarized for distribution)." >&2
        exit 2
    fi
    echo "note: SEMEL_DEV_APPLE_CERT=1 enabled (local Apple Development signing only — never distribute)."
    SWIFT_EXTRA_FLAGS=(-Xswiftc -DSEMEL_DEV_APPLE_CERT)
    GO_EXTRA_FLAGS=(-tags semel_dev_apple_cert)
fi

OUT_DIR="${SEMEL_OUT_DIR:-${REPO_ROOT}/dist/macos}"
APP_BUNDLE="${OUT_DIR}/SemelNotary.app"
CONTENTS="${APP_BUNDLE}/Contents"
MACOS_DIR="${CONTENTS}/MacOS"
LAUNCH_AGENTS_DIR="${CONTENTS}/Library/LaunchAgents"
WORK_TMP="$(mktemp -d)"
trap 'rm -rf "${WORK_TMP}"' EXIT

echo "==> Building SemelNotary (Swift release)"
swift build --package-path "${PKG_DIR}" -c release ${SWIFT_EXTRA_FLAGS[@]+"${SWIFT_EXTRA_FLAGS[@]}"}
BIN_PATH="$(swift build --package-path "${PKG_DIR}" -c release ${SWIFT_EXTRA_FLAGS[@]+"${SWIFT_EXTRA_FLAGS[@]}"} --show-bin-path)/SemelNotary"
if [[ ! -x "${BIN_PATH}" ]]; then
    echo "error: compiled SemelNotary executable not found at ${BIN_PATH}" >&2
    exit 2
fi

echo "==> Assembling ${APP_BUNDLE}"
rm -rf "${APP_BUNDLE}"
mkdir -p "${MACOS_DIR}" "${LAUNCH_AGENTS_DIR}"

cp "${BIN_PATH}" "${MACOS_DIR}/SemelNotary"
chmod 0755 "${MACOS_DIR}/SemelNotary"

sed "s/__SEMEL_TEAM_ID__/${TEAM_ID}/g" "${PKG_DIR}/Resources/Info.plist" > "${CONTENTS}/Info.plist"
cp "${PKG_DIR}/Resources/dev.semel.notary.plist" "${LAUNCH_AGENTS_DIR}/dev.semel.notary.plist"
sed "s/__SEMEL_TEAM_ID__/${TEAM_ID}/g" "${PKG_DIR}/Resources/SemelNotary.entitlements" > "${WORK_TMP}/SemelNotary.entitlements"
cp "${PKG_DIR}/Resources/SemelCLI.entitlements" "${WORK_TMP}/SemelCLI.entitlements"
cp "${PKG_DIR}/Resources/SemelProxyFixture.entitlements" "${WORK_TMP}/SemelProxyFixture.entitlements"

if [[ -n "${SEMEL_PROVISIONING_PROFILE:-}" ]]; then
    if [[ ! -f "${SEMEL_PROVISIONING_PROFILE}" ]]; then
        echo "error: SEMEL_PROVISIONING_PROFILE not found at ${SEMEL_PROVISIONING_PROFILE}" >&2
        exit 2
    fi
    cp "${SEMEL_PROVISIONING_PROFILE}" "${CONTENTS}/embedded.provisionprofile"
    chmod 0644 "${CONTENTS}/embedded.provisionprofile"
fi

echo "==> Building semel CLI (Go with build-injected Team ID)"
mkdir -p "${OUT_DIR}"
(
    cd "${REPO_ROOT}"
    go build -trimpath ${GO_EXTRA_FLAGS[@]+"${GO_EXTRA_FLAGS[@]}"} \
        -ldflags "-s -w -X github.com/luke-moss-dev/semel/pkg/notaryipc.TeamID=${TEAM_ID}" \
        -o "${OUT_DIR}/semel" \
        ./cmd/semel
)
chmod 0755 "${OUT_DIR}/semel"

BUILD_PROXY_FIXTURE="${SEMEL_BUILD_PROXY_FIXTURE:-0}"
if [[ "${BUILD_PROXY_FIXTURE}" == "1" ]]; then
    echo "==> Building semel-proxy-fixture (Go test fixture with build-injected Team ID)"
    (
        cd "${REPO_ROOT}"
        go build -trimpath ${GO_EXTRA_FLAGS[@]+"${GO_EXTRA_FLAGS[@]}"} \
            -ldflags "-s -w -X github.com/luke-moss-dev/semel/pkg/notaryipc.TeamID=${TEAM_ID}" \
            -o "${OUT_DIR}/semel-proxy-fixture" \
            ./tests/adversarial/cmd/proxy-fixture
    )
    chmod 0755 "${OUT_DIR}/semel-proxy-fixture"
fi

if [[ -n "${SEMEL_CODESIGN_IDENTITY:-}" ]]; then
    if [[ ! -f "${CONTENTS}/embedded.provisionprofile" ]]; then
        echo "error: signed Developer ID release requires SEMEL_PROVISIONING_PROFILE for Data Protection Keychain and Secure Enclave access." >&2
        exit 2
    fi

    echo "==> Code-signing SemelNotary.app (Hardened Runtime + Library Validation)"
    codesign --force --options runtime,library --timestamp \
        --identifier "dev.semel.notary" \
        --entitlements "${WORK_TMP}/SemelNotary.entitlements" \
        --sign "${SEMEL_CODESIGN_IDENTITY}" \
        "${APP_BUNDLE}"

    echo "==> Code-signing semel CLI (Hardened Runtime + Library Validation)"
    codesign --force --options runtime,library --timestamp \
        --identifier "dev.semel.cli" \
        --entitlements "${WORK_TMP}/SemelCLI.entitlements" \
        --sign "${SEMEL_CODESIGN_IDENTITY}" \
        "${OUT_DIR}/semel"

    verify_hardened_signature() {
        local target="$1"
        local info
        info="$(codesign -dvv --entitlements - "${target}" 2>&1)"
        printf '%s\n' "${info}"
        if ! grep -q "flags=.*runtime" <<< "${info}" || ! grep -q "flags=.*library-validation" <<< "${info}"; then
            echo "error: ${target} is missing required Hardened Runtime or Library Validation flags." >&2
            exit 2
        fi
        for forbidden in \
            "com.apple.security.get-task-allow" \
            "com.apple.security.cs.disable-library-validation" \
            "com.apple.security.cs.allow-dyld-environment-variables"; do
            if grep -q "${forbidden}" <<< "${info}"; then
                echo "error: ${target} contains forbidden entitlement ${forbidden}." >&2
                exit 2
            fi
        done
    }

    echo "==> Verifying signatures and entitlements"
    codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"
    verify_hardened_signature "${APP_BUNDLE}"
    codesign --verify --strict --verbose=2 "${OUT_DIR}/semel"
    verify_hardened_signature "${OUT_DIR}/semel"

    if [[ "${BUILD_PROXY_FIXTURE}" == "1" ]]; then
        echo "==> Code-signing semel-proxy-fixture (Hardened Runtime + Library Validation, dev.semel.proxy)"
        codesign --force --options runtime,library --timestamp \
            --identifier "dev.semel.proxy" \
            --entitlements "${WORK_TMP}/SemelProxyFixture.entitlements" \
            --sign "${SEMEL_CODESIGN_IDENTITY}" \
            "${OUT_DIR}/semel-proxy-fixture"
        codesign --verify --strict --verbose=2 "${OUT_DIR}/semel-proxy-fixture"
        verify_hardened_signature "${OUT_DIR}/semel-proxy-fixture"
    fi

    if [[ -n "${SEMEL_NOTARY_PROFILE:-}" ]]; then
        ARCHIVE="${WORK_TMP}/SemelNotary.zip"
        echo "==> Submitting SemelNotary.app for Apple notarization"
        ditto -c -k --keepParent "${APP_BUNDLE}" "${ARCHIVE}"
        xcrun notarytool submit "${ARCHIVE}" --keychain-profile "${SEMEL_NOTARY_PROFILE}" --wait
        xcrun stapler staple "${APP_BUNDLE}"
        spctl --assess --type execute --verbose=4 "${APP_BUNDLE}"
    else
        echo "note: SEMEL_NOTARY_PROFILE unset; skipping notarytool submission and spctl assessment."
    fi
else
    echo "note: SEMEL_CODESIGN_IDENTITY unset; assembled unsigned bundle at ${APP_BUNDLE} for local inspection."
fi

echo "==> Done: ${APP_BUNDLE} and ${OUT_DIR}/semel"
