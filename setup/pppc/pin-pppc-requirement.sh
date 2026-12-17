#!/bin/bash
# Pin the internal signing cert's leaf SHA-1 into the Sandwalk PPPC CodeRequirements.
# Run this whenever you rotate the signing cert (make-signing-cert.sh prints the hash).
# Usage: ./pin-pppc-requirement.sh <LEAF_SHA1_HEX>
set -euo pipefail
SHA1="${1:?usage: pin-pppc-requirement.sh <leaf-sha1-hex>}"
PROFILE="$(cd "$(dirname "$0")" && pwd)/sandwalk-fda.mobileconfig"

python3 - "$PROFILE" "$SHA1" <<'PY'
import plistlib, sys
path, sha1 = sys.argv[1], sys.argv[2].upper().replace(":", "")
d = plistlib.load(open(path, "rb"))
ids = {"/opt/sandwalk/bin/sandwalk": "com.sandwalk",
       "/opt/sandwalk/bin/kingfisher": "com.sandwalk.kingfisher"}
n = 0
for e in d["PayloadContent"][0]["Services"]["SystemPolicyAllFiles"]:
    ident = ids.get(e.get("Identifier"))
    if ident:
        e["CodeRequirement"] = f'identifier "{ident}" and certificate root = H"{sha1}"'
        n += 1
plistlib.dump(d, open(path, "wb"))
print(f"pinned leaf = {sha1} on {n} entries")
PY

plutil -lint "$PROFILE"
