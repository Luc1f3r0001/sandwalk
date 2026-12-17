#!/bin/bash
# ─────────────────────────────────────────────────────────────────────────────
# make-signing-cert.sh — create a self-signed CODE-SIGNING identity for Sandwalk.
#
# No Apple Developer account is needed. The MDM-delivered PPPC profile is
# the trust anchor for the Full Disk Access grant; this identity only gives the
# binaries a STABLE signature that the profile's CodeRequirement can pin
# (certificate leaf = H"<sha1>"). Notarization / Developer ID are NOT required
# for MDM-managed internal distribution.
#
# Output: a dedicated login-level keychain holding the identity, and the leaf
# SHA-1 you pin in the PPPC. Re-run to rotate the key (then re-pin the PPPC via
# pin-pppc-requirement.sh and rebuild).
#
# SECURITY: the private key lives only in $KEYCHAIN and never leaves this machine.
# The keychain password is written 0600 to $SECRETS_DIR/keychain-password — move
# it to your secrets vault for production; whoever holds it can sign anything that
# gets FDA on the fleet.
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

CN="${SIGN_CN:-Acme Sandwalk Code Signing}"
ORG="${SIGN_ORG:-Acme Technologies}"
KEYCHAIN="${SIGN_KEYCHAIN:-$HOME/Library/Keychains/sandwalk-signing.keychain-db}"
SECRETS_DIR="${SIGN_SECRETS_DIR:-$HOME/.sandwalk-signing}"

WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
mkdir -p "$SECRETS_DIR"; chmod 700 "$SECRETS_DIR"

KCPASS_FILE="$SECRETS_DIR/keychain-password"
if [ ! -f "$KCPASS_FILE" ]; then
    openssl rand -hex 24 > "$KCPASS_FILE"
    chmod 600 "$KCPASS_FILE"
fi
KCPASS="$(cat "$KCPASS_FILE")"
P12PASS="$(openssl rand -hex 24)"

echo "[1/5] Generating self-signed code-signing cert (CN=$CN)…"
openssl req -x509 -newkey rsa:2048 -keyout "$WORK/key.pem" -out "$WORK/cert.pem" \
    -days 3650 -nodes -subj "/CN=$CN/O=$ORG" \
    -addext "basicConstraints=critical,CA:false" \
    -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=critical,codeSigning" >/dev/null 2>&1
# macOS `security import` needs the legacy PKCS#12 format (SHA1 MAC); OpenSSL 3.x
# defaults to a stronger MAC the Security framework rejects. -legacy fixes it.
P12_LEGACY=""; openssl pkcs12 -export -help 2>&1 | grep -q -- '-legacy' && P12_LEGACY="-legacy"
openssl pkcs12 -export $P12_LEGACY -macalg sha1 -inkey "$WORK/key.pem" -in "$WORK/cert.pem" \
    -out "$WORK/id.p12" -name "$CN" -passout "pass:$P12PASS" >/dev/null 2>&1

echo "[2/5] (Re)creating dedicated keychain: $KEYCHAIN"
security delete-keychain "$KEYCHAIN" 2>/dev/null || true
security create-keychain -p "$KCPASS" "$KEYCHAIN"
security set-keychain-settings "$KEYCHAIN"          # disable auto-lock timeout
security unlock-keychain -p "$KCPASS" "$KEYCHAIN"

echo "[3/5] Importing identity + authorizing codesign (non-interactive)…"
security import "$WORK/id.p12" -k "$KEYCHAIN" -P "$P12PASS" -T /usr/bin/codesign -A
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KCPASS" "$KEYCHAIN" >/dev/null 2>&1

echo "[4/5] Adding keychain to the search list…"
EXISTING="$(security list-keychains -d user | sed -e 's/["[:space:]]*//g')"
# shellcheck disable=SC2086
security list-keychains -d user -s "$KEYCHAIN" $EXISTING

echo "[5/5] Computing leaf SHA-1 (the value the PPPC pins)…"
LEAF_SHA1="$(openssl x509 -in "$WORK/cert.pem" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g')"

echo
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  ✓ Sandwalk internal signing identity ready"
echo "    identity : $CN"
echo "    keychain : $KEYCHAIN"
echo "    leaf_sha1: $LEAF_SHA1"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  Next:"
echo "    1. Pin it in the PPPC:  ./pin-pppc-requirement.sh $LEAF_SHA1"
echo "    2. Build signed:        SIGN_APP_IDENTITY=\"$CN\" SIGN_KEYCHAIN=\"$KEYCHAIN\" bash ../../build.sh <version>"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
