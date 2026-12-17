#!/bin/bash
# Sandwalk install — the MDM command, runs as root.
#
# Installs the latest release ONLY if it carries a valid signature from the
# Sandwalk release key. The public key is pinned below; the private key exists
# only on the release machine. Nothing in S3 or AWS can produce a signature, so
# a swapped package is refused. This command never needs editing for a new
# release — only if the release key or the agent key is rotated.
#
# Source of truth: setup/mdm/install-sandwalk.sh in the sandwalk repo.
# The agent key is NOT in the repo: replace __AGENT_KEY__ when pasting into
# the MDM. Restrict who can edit this command — it runs as root on every Mac.
set -euo pipefail

AGENT_KEY="__AGENT_KEY__"
CONFIG_URL="${SANDWALK_CONFIG_URL:-https://api.sandwalk.example.com/sandwalk/config?version=0}"
INSTALLER="${SANDWALK_INSTALLER:-/usr/sbin/installer}"

# Placeholder: replace with YOUR release public key (agent/internal/release/release-pub.pem).
PUBKEY='-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEJOY2KK8lVLdRFuUsVdDcyZG0S3at
0166nzz4FNfX7vKCS+BTsfLpfQQfuhJ4TL7KBpAh74f6aDD15p8EWC7Jdg==
-----END PUBLIC KEY-----'

# Private, root-only temp dir instead of a fixed /tmp path; always removed,
# including when a step fails.
WORK="$(mktemp -d /private/var/tmp/sandwalk-install.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

echo "Fetching latest Sandwalk version..."
RESPONSE=$(curl --proto '=https' -fsSL --max-time 30 "$CONFIG_URL" \
  -H "Authorization: Bearer $AGENT_KEY" -H "X-Agent-Key: $AGENT_KEY")
PKG_URL=$(/usr/bin/plutil -extract download_url raw -o - - <<<"$RESPONSE" 2>/dev/null || true)
VERSION=$(/usr/bin/plutil -extract latest_version raw -o - - <<<"$RESPONSE" 2>/dev/null || true)
SIG_B64=$(/usr/bin/plutil -extract signature raw -o - - <<<"$RESPONSE" 2>/dev/null || true)

if [ -z "$PKG_URL" ] || [ -z "$SIG_B64" ]; then
  echo "Failed to get download URL or signature" >&2
  exit 1
fi

echo "Downloading Sandwalk v$VERSION..."
curl --proto '=https' -fsSL --max-time 300 -o "$WORK/Sandwalk.pkg" "$PKG_URL"

printf '%s\n' "$PUBKEY" > "$WORK/release.pub"
printf '%s' "$SIG_B64" | /usr/bin/base64 -d > "$WORK/Sandwalk.pkg.sig"
if ! /usr/bin/openssl dgst -sha256 -verify "$WORK/release.pub" \
       -signature "$WORK/Sandwalk.pkg.sig" "$WORK/Sandwalk.pkg" >/dev/null; then
  echo "REFUSED: Sandwalk v$VERSION has no valid release signature. Not installed." >&2
  echo "Possible tampering. Alert the security team." >&2
  exit 1
fi

echo "Installing Sandwalk v$VERSION (signature verified)..."
"$INSTALLER" -pkg "$WORK/Sandwalk.pkg" -target /

echo "Sandwalk v$VERSION installed successfully"
