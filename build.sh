#!/bin/bash
# Sandwalk v2 build — single Go binary agent + bundled Kingfisher → .pkg
#
# Produces releases/Sandwalk-<version>.pkg. Does NOT upload to S3.
set -e

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
VERSION="${1:?usage: build.sh <version>  e.g. build.sh 1.4.45}"
IDENTIFIER="com.sandwalk"
KINGFISHER_IDENTIFIER="com.sandwalk.kingfisher"
BUILD_DIR="$REPO_ROOT/build/pkg"
RELEASES_DIR="$REPO_ROOT/releases"
# Prefer the VENDORED pinned binary over whatever Homebrew currently has.
# Relying on /opt/homebrew made the build depend on a package manager that
# upgrades itself: `brew upgrade` moved Kingfisher 1.113.0 -> 2.0.0 and the
# pinned source binary vanished from the machine, blocking the 1.4.41 build
# entirely. The vendored copy is gitignored (24 MB) but stable — restore it from
# MongoDB's official release if missing; the pin below verifies it either way.
_VENDORED_KF="$(cd "$(dirname "$0")" && pwd)/vendor/kingfisher-1.113.0/kingfisher"
if [ -z "${KINGFISHER_SRC:-}" ] && [ -x "$_VENDORED_KF" ]; then
    KINGFISHER_SRC="$_VENDORED_KF"
fi
KINGFISHER_SRC="${KINGFISHER_SRC:-/opt/homebrew/bin/kingfisher}"

# ── Kingfisher supply-chain pin ───────────────────────────────────────────────
# The bundled Kingfisher is pinned by version + SHA-256 so a drifted or tampered
# upstream (an unexpected `brew upgrade`, a bad bottle, a MITM) can NEVER be
# shipped and then re-signed with OUR identity (com.sandwalk.kingfisher).
# Bump these DELIBERATELY when moving to a new release, and re-verify the new
# binary's provenance (checksum vs MongoDB's official Kingfisher release) FIRST.
# Value is the SHA-256 of the PRE-signing source binary ($KINGFISHER_SRC).
KINGFISHER_VERSION="${KINGFISHER_VERSION:-1.113.0}"
# 2026-08-28: re-pinned from 118bb7ac… to the hash below. The old value was the
# SHA-256 of HOMEBREW's 1.113.0 bottle, which Homebrew rebuilds and relocates —
# so it could never be reproduced from an official source, and vanished the
# moment brew upgraded. This value is MongoDB's OWN darwin-arm64 1.113.0
# release, matching the CHECKSUM-darwin-arm64.txt shipped inside their tarball.
# Same Kingfisher version as before: no scanner behaviour change, better provenance.
KINGFISHER_SHA256="${KINGFISHER_SHA256:-8195131b65f19c8d73c94608568ee1bcbfe07a433caf55daaa81c5dc598f77b0}"

# ── osquery supply-chain pin ──────────────────────────────────────────────────
# osqueryi is bundled for the software inventory feature (v1.4.x+). Pinned by
# version + SHA-256 against the source binary. Bump deliberately when upgrading.
# Set LEAN_BUILD=1 to skip osquery for a lean secrets-scanner-only build (v1.3.x).
LEAN_BUILD="${LEAN_BUILD:-0}"
# 2026-12-10: pinned to a VENDORED copy, like Kingfisher. The old source was
# a system osqueryd install, which auto-updates: it moved 5.23.1 -> 5.24.1 and the
# build failed the pin. A vendored, verified copy keeps builds independent of
# whatever the build host has installed. Restore it from those
# packages (pkgutil --expand-full) if missing; the pin verifies it either way.
_VENDORED_OSQ="$REPO_ROOT/vendor/osquery-5.23.1/osqueryd"
if [ -z "${OSQUERY_SRC:-}" ] && [ -x "$_VENDORED_OSQ" ]; then
    OSQUERY_SRC="$_VENDORED_OSQ"
fi
OSQUERY_SRC="${OSQUERY_SRC:-/opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd}"
OSQUERY_VERSION="${OSQUERY_VERSION:-5.23.1}"
# Set this to the SHA-256 of YOUR verified osqueryd (build.sh prints it on a mismatch).
OSQUERY_SHA256="${OSQUERY_SHA256:-}"

# ── Code-signing (env-driven) ─────────────────────────────────────────────────
# NO Apple Developer account is required. The MDM-delivered PPPC profile in
# setup/pppc/ is the trust anchor; the binaries only need a STABLE signature it can
# pin (certificate leaf = H"…"). A self-signed internal cert is enough — create one
# once with setup/pppc/make-signing-cert.sh, then set:
#   SIGN_APP_IDENTITY       identity name, e.g. "Acme Sandwalk Code Signing"
#   SIGN_KEYCHAIN           keychain holding it (default: the one make-signing-cert.sh creates)
#   SIGN_KEYCHAIN_PASSWORD  optional; else read from ~/.sandwalk-signing/keychain-password
# Leave SIGN_APP_IDENTITY unset for an ad-hoc build (local install only; PPPC inert).
# The following are OPTIONAL and NOT needed for MDM-managed internal distribution
# (they only matter for Gatekeeper on non-MDM/manual installs):
#   SIGN_PKG_IDENTITY   Developer ID Installer identity to sign the .pkg
#   NOTARY_PROFILE      notarytool profile to notarize + staple
SIGN_APP_IDENTITY="${SIGN_APP_IDENTITY:-}"
SIGN_KEYCHAIN="${SIGN_KEYCHAIN:-$HOME/Library/Keychains/sandwalk-signing.keychain-db}"
SIGN_KEYCHAIN_PASSWORD="${SIGN_KEYCHAIN_PASSWORD:-}"
SIGN_PKG_IDENTITY="${SIGN_PKG_IDENTITY:-}"
NOTARY_PROFILE="${NOTARY_PROFILE:-}"

export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Sandwalk v2 build — version $VERSION"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Preflight
command -v go >/dev/null      || { echo "ERROR: go not found"; exit 1; }
command -v pkgbuild >/dev/null || { echo "ERROR: pkgbuild not found (Xcode CLT)"; exit 1; }
[ -x "$KINGFISHER_SRC" ]      || { echo "ERROR: kingfisher not found at $KINGFISHER_SRC (brew install kingfisher)"; exit 1; }
[ -x "$OSQUERY_SRC" ]         || { echo "ERROR: osqueryi not found at $OSQUERY_SRC"; exit 1; }

# ── Clean payload tree ────────────────────────────────────────────────────────
rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/root/opt/sandwalk/bin"
mkdir -p "$BUILD_DIR/scripts"
mkdir -p "$RELEASES_DIR"

# ── 1. Compile the Go agent (native arm64, CGO for FSEvents) ──────────────────
echo "[1/4] Compiling Go agent..."
( cd "$REPO_ROOT/agent" && CGO_ENABLED=1 go build \
    -ldflags "-X main.version=$VERSION -s -w" \
    -o "$BUILD_DIR/root/opt/sandwalk/bin/sandwalk" ./cmd/sandwalk )
echo "      ✓ $(du -h "$BUILD_DIR/root/opt/sandwalk/bin/sandwalk" | cut -f1) binary"

# ── 2. Bundle Kingfisher (verify supply-chain pin FIRST) ──────────────────────
echo "[2/4] Bundling Kingfisher..."
# Verify the SOURCE binary against the pin BEFORE copying + re-signing it. We
# re-sign Kingfisher as com.sandwalk.kingfisher, so an unverified upstream
# would be laundered into a trusted, FDA-granted binary — fail closed instead.
KF_SHA="$(shasum -a 256 "$KINGFISHER_SRC" | awk '{print $1}')"
KF_VER="$("$KINGFISHER_SRC" --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
if [ -z "$KINGFISHER_SHA256" ] || [ -z "$KINGFISHER_VERSION" ]; then
    echo "ERROR: Kingfisher is not pinned. Detected on this build host:"
    echo "         KINGFISHER_VERSION=\"$KF_VER\""
    echo "         KINGFISHER_SHA256=\"$KF_SHA\""
    echo "       Verify this is the intended, trusted Kingfisher release, then pin"
    echo "       both at the top of build.sh (or export them) and re-run."
    exit 1
fi
if [ "$KF_SHA" != "$KINGFISHER_SHA256" ]; then
    echo "ERROR: Kingfisher SHA-256 mismatch — refusing to bundle."
    echo "         expected: $KINGFISHER_SHA256  (pinned)"
    echo "         got:      $KF_SHA"
    echo "         source:   $KINGFISHER_SRC  (version: ${KF_VER:-unknown})"
    echo "       The build host's Kingfisher differs from the pin. If this is an"
    echo "       intentional upgrade, re-pin DELIBERATELY after verifying the new"
    echo "       binary's provenance (checksum vs MongoDB's official release)."
    exit 1
fi
if [ -n "$KF_VER" ] && [ "$KF_VER" != "$KINGFISHER_VERSION" ]; then
    echo "ERROR: Kingfisher version mismatch — expected $KINGFISHER_VERSION, got $KF_VER"
    exit 1
fi
echo "      ✓ pin verified: Kingfisher v$KINGFISHER_VERSION  sha256=${KINGFISHER_SHA256:0:16}…"
cp "$KINGFISHER_SRC" "$BUILD_DIR/root/opt/sandwalk/bin/kingfisher"
# Record the pinned version in the payload for fleet auditability.
echo "$KINGFISHER_VERSION" > "$BUILD_DIR/root/opt/sandwalk/KINGFISHER_VERSION"
echo "      ✓ bundled + recorded /opt/sandwalk/KINGFISHER_VERSION ($KINGFISHER_VERSION)"

# ── 2.5 Bundle osquery (verify supply-chain pin FIRST) ───────────────────────
OSQUERY_BIN=""
if [ "$LEAN_BUILD" = "1" ]; then
    echo "[2.5] LEAN_BUILD=1 — skipping osquery (secrets-scanner-only build)"
    # Remove any leftover osqueryi from a previous build in this directory.
    rm -f "$BUILD_DIR/root/opt/sandwalk/bin/osqueryi" "$BUILD_DIR/root/opt/sandwalk/OSQUERY_VERSION"
else
    echo "[2.5] Bundling osqueryi..."
    OQ_SHA="$(shasum -a 256 "$OSQUERY_SRC" | awk '{print $1}')"
    if [ "$OQ_SHA" != "$OSQUERY_SHA256" ]; then
        echo "ERROR: osquery SHA-256 mismatch — refusing to bundle."
        echo "         expected: $OSQUERY_SHA256  (pinned)"
        echo "         got:      $OQ_SHA"
        echo "         source:   $OSQUERY_SRC"
        exit 1
    fi
    echo "      ✓ pin verified: osquery v$OSQUERY_VERSION  sha256=${OSQUERY_SHA256:0:16}…"
    cp "$OSQUERY_SRC" "$BUILD_DIR/root/opt/sandwalk/bin/osqueryi"
    chmod +x "$BUILD_DIR/root/opt/sandwalk/bin/osqueryi"
    echo "$OSQUERY_VERSION" > "$BUILD_DIR/root/opt/sandwalk/OSQUERY_VERSION"
    echo "      ✓ bundled + recorded /opt/sandwalk/OSQUERY_VERSION ($OSQUERY_VERSION)"
    OSQUERY_BIN="$BUILD_DIR/root/opt/sandwalk/bin/osqueryi"
fi

# ── 2.5 Code-sign binaries ────────────────────────────────────────────────────
# The PPPC profile's CodeRequirement pins these exact identifiers, so we set them
# with -i. Without SIGN_APP_IDENTITY the binaries stay ad-hoc and the PPPC is inert.
SANDWALK_BIN="$BUILD_DIR/root/opt/sandwalk/bin/sandwalk"
KINGFISHER_BIN="$BUILD_DIR/root/opt/sandwalk/bin/kingfisher"
if [ -n "$SIGN_APP_IDENTITY" ]; then
    echo "[sign] Code-signing binaries as '$SIGN_APP_IDENTITY'..."
    KCARG=()
    if [ -n "$SIGN_KEYCHAIN" ] && [ -f "$SIGN_KEYCHAIN" ]; then
        KCARG=(--keychain "$SIGN_KEYCHAIN")
        KCPASS="$SIGN_KEYCHAIN_PASSWORD"
        [ -z "$KCPASS" ] && [ -f "$HOME/.sandwalk-signing/keychain-password" ] && KCPASS="$(cat "$HOME/.sandwalk-signing/keychain-password")"
        [ -n "$KCPASS" ] && security unlock-keychain -p "$KCPASS" "$SIGN_KEYCHAIN"
    fi
    # No --options runtime / --timestamp — those are for Apple notarization, which
    # MDM-managed internal distribution does not need. The PPPC matches on the cert
    # leaf hash (pinned in setup/pppc/), so a plain signature is sufficient.
    codesign --force --sign "$SIGN_APP_IDENTITY" "${KCARG[@]}" -i "$KINGFISHER_IDENTIFIER" "$KINGFISHER_BIN"
    codesign --force --sign "$SIGN_APP_IDENTITY" "${KCARG[@]}" -i "$IDENTIFIER" "$SANDWALK_BIN"
    [ -n "$OSQUERY_BIN" ] && codesign --force --sign "$SIGN_APP_IDENTITY" "${KCARG[@]}" -i "com.osquery.osqueryd" "$OSQUERY_BIN"
    VERIFY_BINS=("$SANDWALK_BIN" "$KINGFISHER_BIN"); [ -n "$OSQUERY_BIN" ] && VERIFY_BINS+=("$OSQUERY_BIN")
    codesign --verify --strict "${VERIFY_BINS[@]}"
    echo "      ✓ signed: $(codesign -dv "$SANDWALK_BIN" 2>&1 | grep -E 'Authority=|Identifier=' | tr '\n' ' ')"
else
    # Ad-hoc build: no certificate, but still set the correct bundle identifiers.
    # The PPPC CodeRequirement uses identifier-only (no cert hash), so the TCC grant
    # works as long as the binary's identifier matches — regardless of signing cert.
    codesign --force --sign - -i "$KINGFISHER_IDENTIFIER"  "$KINGFISHER_BIN"
    codesign --force --sign - -i "$IDENTIFIER"             "$SANDWALK_BIN"
    [ -n "$OSQUERY_BIN" ] && codesign --force --sign - -i "com.osquery.osqueryd" "$OSQUERY_BIN"
    echo "[sign] SKIPPED — SIGN_APP_IDENTITY unset (ad-hoc; identifiers set for PPPC)"
fi

# ── 3. VERSION + plist + scripts ──────────────────────────────────────────────
echo "[3/4] Assembling payload..."
echo "$VERSION" > "$BUILD_DIR/root/opt/sandwalk/VERSION"
cp "$REPO_ROOT/setup/com.sandwalk.daemon.plist" "$BUILD_DIR/root/opt/sandwalk/"
# Inject the agent API key at build time — it is NOT committed to git. Provide it
# via the AGENT_KEY env var or ~/.sandwalk-signing/agent-key (0600, untracked).
AGENT_KEY="${AGENT_KEY:-$(cat "$HOME/.sandwalk-signing/agent-key" 2>/dev/null)}"
[ -n "$AGENT_KEY" ] || { echo "ERROR: AGENT_KEY not set (env or ~/.sandwalk-signing/agent-key)"; exit 1; }
sed -i '' "s|__AGENT_KEY__|$AGENT_KEY|" "$BUILD_DIR/root/opt/sandwalk/com.sandwalk.daemon.plist"
cp "$REPO_ROOT/setup/preinstall"  "$BUILD_DIR/scripts/preinstall"
cp "$REPO_ROOT/setup/postinstall" "$BUILD_DIR/scripts/postinstall"
chmod +x "$BUILD_DIR/scripts/preinstall" "$BUILD_DIR/scripts/postinstall"

# Optional: pin this install (disable self-update) so the S3 channel can't revert
# it. Used for local/test builds like the signed 1.3.0 under evaluation.
if [ "${DISABLE_AUTOUPDATE:-}" = "1" ]; then
    touch "$BUILD_DIR/root/opt/sandwalk/DISABLE_AUTOUPDATE"
    echo "      ⚠ auto-update DISABLED for this build (marker /opt/sandwalk/DISABLE_AUTOUPDATE)"
fi

# ── 4. Build the .pkg (signed with the Developer ID Installer cert if provided) ─
echo "[4/4] Building .pkg..."
PKG="$RELEASES_DIR/Sandwalk-$VERSION.pkg"
PKGBUILD_SIGN=()
[ -n "$SIGN_PKG_IDENTITY" ] && PKGBUILD_SIGN=(--sign "$SIGN_PKG_IDENTITY")
pkgbuild \
    --root        "$BUILD_DIR/root" \
    --scripts     "$BUILD_DIR/scripts" \
    --identifier  "$IDENTIFIER" \
    --version     "$VERSION" \
    --install-location "/" \
    "${PKGBUILD_SIGN[@]}" \
    "$PKG"

# ── 4b. Release signature (mandatory) ────────────────────────────────────────
# Every agent verifies this signature, with the public key compiled into it,
# before running the installer — and so does the MDM install command. The
# private key lives only on the release machine; nothing in AWS can sign. A
# build that cannot sign must not produce a publishable package.
RELEASE_KEY="${RELEASE_KEY:-$HOME/.sandwalk-signing/release-key.pem}"
RELEASE_PUB="$REPO_ROOT/agent/internal/release/release-pub.pem"
SIG="$PKG.sig"
echo "[sign] Release signature..."
[ -f "$RELEASE_KEY" ] || { rm -f "$PKG"; echo "ERROR: release key not found at $RELEASE_KEY — refusing to produce an unsigned release."; exit 1; }
/usr/bin/openssl dgst -sha256 -sign "$RELEASE_KEY" -out "$SIG" "$PKG"
# Verify with the SAME public key the agent embeds and the same stock openssl
# the MDM command uses, so a key mismatch fails here, not on hundreds of laptops.
if ! /usr/bin/openssl dgst -sha256 -verify "$RELEASE_PUB" -signature "$SIG" "$PKG" >/dev/null; then
    rm -f "$PKG" "$SIG"
    echo "ERROR: signature does not verify against $RELEASE_PUB — release key and embedded public key differ."
    exit 1
fi
echo "      ✓ signed and verified: $(basename "$SIG")"

# ── 5. Notarize + staple (only if a notarytool profile is configured) ─────────
if [ -n "$NOTARY_PROFILE" ]; then
    echo "[notary] Submitting to Apple notary service (profile: $NOTARY_PROFILE)..."
    xcrun notarytool submit "$PKG" --keychain-profile "$NOTARY_PROFILE" --wait
    xcrun stapler staple "$PKG"
    echo "      ✓ notarized + stapled"
else
    echo "[notary] SKIPPED — NOTARY_PROFILE unset (pkg not notarized)"
fi

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ✓ $PKG"
echo "  ✓ $SIG  (release signature)"
echo "  $(du -h "$PKG" | cut -f1)  (NOT uploaded to S3)"
if [ -n "$SIGN_APP_IDENTITY" ]; then
    echo "  signed: $SIGN_APP_IDENTITY  →  the MDM-delivered PPPC (setup/pppc/) applies once the profile is deployed"
else
    echo "  ad-hoc: unsigned  →  run setup/pppc/make-signing-cert.sh, then set SIGN_APP_IDENTITY to make the PPPC functional"
fi
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
