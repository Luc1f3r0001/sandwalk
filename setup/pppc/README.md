# Sandwalk — Full Disk Access PPPC Profile (MDM)

This directory ships a macOS **PPPC (Privacy Preferences Policy Control)** configuration
profile that grants the **Sandwalk endpoint secrets scanner** Full Disk Access (FDA) via MDM —
**no Apple Developer account required.**

- **Profile:** `sandwalk-fda.mobileconfig`
- **TCC service granted:** `SystemPolicyAllFiles` (Full Disk Access)
- **Scope:** `System` (device-level), `PayloadType=Configuration`
- **Binaries granted:**
  - `/opt/sandwalk/bin/sandwalk` — identifier `com.sandwalk` (root LaunchDaemon `com.sandwalk.daemon`)
  - `/opt/sandwalk/bin/kingfisher` — identifier `com.sandwalk.kingfisher` (scan worker spawned by the daemon)

---

## Key idea: MDM is the trust anchor — no Apple license needed

A PPPC profile delivered by **MDM to a supervised device is authoritative on its own** — Apple is
not involved in approving the grant. The only requirement is that the target binaries carry a
**stable code signature** that the profile's `CodeRequirement` can match deterministically.

That signature does **not** have to be an Apple Developer ID. A **self-signed internal code-signing
certificate is sufficient**, because we pin the requirement to that cert's **leaf hash**:

```
identifier "com.sandwalk"            and certificate leaf = H"<internal-cert-sha1>"
identifier "com.sandwalk.kingfisher" and certificate leaf = H"<internal-cert-sha1>"
```

**Notarization and hardened runtime are NOT required** for MDM-managed internal distribution
(they only matter for Gatekeeper on manually-downloaded software; MDM-pushed `.pkg`s bypass Gatekeeper).

What **won't** work:
- **Ad-hoc signing** (no certificate): the only thing pinnable is the `cdhash`, which changes every
  build — it would break auto-update. So the binaries must be signed with the stable internal cert.
- **Path-only / no `CodeRequirement`:** not reliably honored, and spoofable.

---

## What this profile does and why

The Sandwalk daemon runs as **root** and scans `/` for secrets. Root does **not** bypass macOS
privacy controls. **TCC** gates access to user-protected locations (`~/Downloads`, `~/Documents`,
`~/Desktop`, `~/Library/Mail`, Photos, etc.) for **every** process regardless of uid; without a grant,
`open()` on those paths returns `Operation not permitted` and the FSEvents watcher misses changes there.

Two facts drive the design:

- **TCC attributes file access to the process that makes the syscall.** The `sandwalk` daemon spawns
  `kingfisher` as a **separate child process**, and **kingfisher** is what actually `open()`s files
  during a scan. So **both** binaries must be granted FDA — granting only the daemon is not enough.
- **`SystemPolicyAllFiles` (Full Disk Access)** is the correct grant for a full-disk root scanner: a
  strict **superset** of the per-folder Desktop/Downloads/Documents grants, also covering Mail,
  Messages, Safari data, Time Machine, and other protected stores.

---

## Setup — three steps, all free

### 1. Create the internal signing identity (once)

```bash
cd setup/pppc
./make-signing-cert.sh
```

This generates a self-signed **code-signing** certificate in a dedicated keychain
(`~/Library/Keychains/sandwalk-signing.keychain-db`), authorizes `codesign` to use it
non-interactively, and prints the **leaf SHA-1** you pin in the profile. Re-run it to rotate the key.

> **SECURITY:** the private key lives only in that keychain and never leaves the build machine. The
> keychain password is written `0600` to `~/.sandwalk-signing/keychain-password` — **move it to your
> secrets vault** for production. Whoever holds this key can sign anything that gets FDA on the fleet.

### 2. Pin the cert into the profile

```bash
./pin-pppc-requirement.sh <LEAF_SHA1>     # the hash printed by step 1
```

This rewrites both `CodeRequirement`s in `sandwalk-fda.mobileconfig` to
`identifier "…" and certificate leaf = H"<LEAF_SHA1>"` and re-lints the profile.

### 3. Build a signed pkg

```bash
SIGN_APP_IDENTITY="Acme Sandwalk Code Signing" bash build.sh <version>
```

`build.sh` unlocks the signing keychain, signs both binaries with the internal identity (setting the
`com.sandwalk` / `com.sandwalk.kingfisher` identifiers), and packages them. No
`--options runtime`, no notarization — not needed for MDM.

**Verify the signed binaries satisfy the pinned requirement** (this is the definitive check):

```bash
codesign --verify --strict \
  -R '=identifier "com.sandwalk" and certificate leaf = H"<LEAF_SHA1>"' \
  build/pkg/root/opt/sandwalk/bin/sandwalk        # → exits 0 on MATCH
codesign --verify --strict \
  -R '=identifier "com.sandwalk.kingfisher" and certificate leaf = H"<LEAF_SHA1>"' \
  build/pkg/root/opt/sandwalk/bin/kingfisher
```

---

## Deploying via the MDM

Two things must reach the device: the **PPPC profile** and the **signed pkg**. Order doesn't matter —
the grant only takes effect once both are present (a signed binary runs fine without the profile, and
the profile is harmlessly inert until the matching signed binary is installed).

MDM-delivered PPPC/TCC profiles are honored **even though the `.mobileconfig` itself is unsigned** —
the MDM channel is the trust anchor. You do **not** need to sign the profile.

> **`PayloadScope=System` requires MDM delivery.** A System-scope TCC profile takes effect only when
> pushed via MDM to an **enrolled** device — double-clicking the `.mobileconfig` locally will **not**
> apply it. Confirm the target Macs are MDM-enrolled.

1. Sign in to the **your MDM admin console**.
2. the configuration-profile section of your MDM.
3. Create a **custom configuration profile** (macOS) and **upload** `sandwalk-fda.mobileconfig`.
4. Push the **signed `.pkg`** as a managed software install (your MDM's software distribution, or a script),
   or via your existing pkg-distribution path.
5. **Scope** both to the **Mac device group** that runs Sandwalk (e.g. `Endpoints — Sandwalk`). Do not
   scope broadly — FDA is a powerful grant.

---

## Post-deploy verification on a device

1. **Profile present:** System Settings → **General → Device Management** shows *"Sandwalk — Full Disk
   Access"* installed by your MDM.
2. **Grant present:** System Settings → **Privacy & Security → Full Disk Access** lists the Sandwalk
   binaries as enabled (MDM-managed, not user-toggleable).
3. **No more EPERM:** the daemon log no longer shows `Operation not permitted` on `~/Downloads`,
   `~/Documents`, `~/Desktop`, or Mail. Run a scan and confirm those paths are read.
4. **TCC logs (optional):**
   ```bash
   sudo log show --predicate 'subsystem == "com.apple.TCC"' --last 10m
   ```
   Look for allow decisions for `com.sandwalk` / `com.sandwalk.kingfisher`.

If the profile is installed but access is still denied, the running binary's signature does not satisfy
the `CodeRequirement`. Re-check `codesign -dv --verbose=4` — the `Identifier` must match and the leaf
cert hash must equal what the profile pins (rotate → re-pin → rebuild if the cert changed).

---

## Alternative: narrower 3-folder grant (no FDA)

If a deployment must avoid Full Disk Access, replace the `Services` dict's `SystemPolicyAllFiles` with
per-folder keys — `SystemPolicyDesktopFolder`, `SystemPolicyDownloadsFolder`,
`SystemPolicyDocumentsFolder` — each containing the same two binary entries and `CodeRequirement`s.
`SystemPolicyAllFiles` is a strict superset and is preferred for a full-disk scanner; use the narrow
variant only when policy forbids FDA and reduced scan scope is acceptable.

---

## Files

| File | Purpose |
|------|---------|
| `sandwalk-fda.mobileconfig` | The PPPC profile (SystemPolicyAllFiles, two binary entries, leaf-hash pinned). Validated with `plutil -lint`. |
| `make-signing-cert.sh` | Creates the self-signed internal code-signing identity + prints the leaf SHA-1. |
| `pin-pppc-requirement.sh` | Pins a given leaf SHA-1 into the profile's `CodeRequirement`s (run after rotating the cert). |
| `README.md` | This guide. |
