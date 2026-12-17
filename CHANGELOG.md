# Sandwalk v1.4.49 — canary tokens are never set off

## Fixed

- **Sandwalk no longer sets off AWS canary tokens.** A canary token is an AWS
  key planted to catch misuse: the first call made with it raises an alert.
  Sandwalk validates every AWS key it finds by calling AWS with it, so a canary
  on a laptop was set off on every scan of its file (and the watcher rescans a
  file each time it changes). The policy now carries `skip_aws_accounts`, a
  list of canary-only AWS accounts, and the agent passes it to Kingfisher on
  every scan (files, the live watcher, git history). Keys from those accounts
  are still found but never sent to AWS. Measured with the real Kingfisher:
  9 connection attempts for one canary key without the list, 0 with it.
  The list starts with Acme's own canary account and the 26 canary accounts
  TruffleHog tracks; Kingfisher also skips Thinkst's accounts on its own. The
  list is edited in the Terraform-managed policy, with no new agent release.
- **`sandwalk status` and `sandwalk findings` no longer show 0 findings to a
  normal user.** Since 1.4.48 the local findings database is root-only, and
  the CLI reported the permission error as "out of memory (14)" and then
  showed nothing. It now says to run the command with `sudo`, or to use the
  dashboard.

## Release process

- **A new release is offered only once its package is uploaded.** Terraform
  updated the rollout file and uploaded the package in parallel; for 1.4.48 the
  beta channel named the package five seconds before it existed. The rollout
  file and the config Lambda now wait for the package and its signature.
- **The build no longer depends on the installed osquery.** The build took
  osquery from the build host's system install, which updated itself (5.23.1 to 5.24.1) and broke
  the supply-chain pin. It now uses a vendored copy of the exact osquery
  shipped in 1.4.47 and 1.4.48, pinned by hash.

# Sandwalk v1.4.48 — updates are signed, and the fleet key is no longer readable by users

## Security

- **Self-update installs only signed packages.** The agent used to install
  whatever package the config endpoint pointed at, as root, with no check —
  so anyone able to write the release bucket or change the config Lambda had
  root on every Mac. Each release is now signed with an ECDSA P-256 key that
  exists only on the release machine; the agent verifies the signature against
  a public key compiled into it and refuses anything else. The MDM
  install command verifies the same signature with the stock macOS `openssl`.
  This is the first signed release: agents on 1.4.47 and older install it the
  old way; every update after it is verified.
- **Update downloads are private.** The package used to land at a predictable
  path in world-writable `/tmp`, opened in a way that followed symlinks, so a
  local user could swap it before the installer ran. Downloads now go to a
  fresh root-only directory under `/var/db/sandwalk/update`.
- **The fleet agent key is root-only.** The LaunchDaemon plist was mode 0644,
  so any user on any fleet Mac could read the key. It is now 0600, and the
  agent's data directory (`/var/db/sandwalk`) is 0700 with 0600 files.
- **New agent key.** This release carries a new key; the old one stays
  accepted for a short switchover window and is then rejected everywhere.

## Fixed

- **A Kingfisher crash no longer reads as a clean scan.** The exit status was
  ignored, so a crash, an out-of-memory kill or a bad flag returned "no
  secrets" — and reconcile then closed live findings. Any exit other than
  success is now a failed scan; files are retried on the next sweep, and the
  error is logged with Kingfisher's stderr.
- **Dart and Flutter caches are no longer scanned.** The Dart analysis
  server's cache (`~/.dartServer`) and each project's `.dart_tool` are
  generated files that the IDE rewrites constantly. On one developer's Mac,
  `~/.dartServer` held about 530,000 files (5.3 GB). Full scans read all of
  them, and the file watcher rescanned them throughout every Flutter session.
  Both folders are now skipped, like `.pub-cache` and `.gradle`. They hold no
  user-written secrets.
- **Folders named `dev`, `bin` or `sbin` are scanned again.** These names
  were skipped wherever they appeared in a path, to keep out the system's
  `/dev`, `/bin` and `/usr/bin`. That also hid every user folder with those
  names, such as `~/dev/<project>` or a project's `bin/`, from the secret
  scan and the file watcher. The system folders (`/dev`, `/bin`, `/sbin`,
  `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`,
  `/opt/homebrew/bin`, `/opt/homebrew/sbin`) are now skipped by their exact
  location instead. The first full scan after updating reads these folders
  once, about 17,000 files on a typical developer Mac. Findings already in
  them will appear on the dashboard for the first time.

## Changed

- `sandwalk version` reads the latest version from the daemon instead of the
  key. `sandwalk update` needs `sudo` and runs the verified update path.
- `sandwalk scan` and `sandwalk validate-all` use your `sandwalk login`
  session and say why they failed (not signed in, not an admin, VPN) instead
  of always blaming the VPN.
- `build.sh` requires a version argument and a release key.

## Dashboard and server (deployed before this agent; see release notes R1)

- The dashboard no longer accepts the agent key on any route. Reads need a
  signed-in person; every change (status, rescan, validate, scan-all) needs an
  admin. The unused agent routes on the dashboard are removed.
- Impact answers for package names containing `_` (e.g. `typing_extensions`),
  and its rotation worklist includes `removed_active` findings.
- A finding marked `fixed` reopens if the agent reports the secret live again.
- Google sign-in requires a verified email and the Workspace `hd` claim.
- The software ranking returns "unavailable" for sources too large to rank
  live, instead of an error that showed as "nothing to rank".

# Sandwalk v1.4.47 — scans no longer take over the Mac

## Fixed

- **A full scan pinned ~8 cores for minutes.** Measured on 1.4.46 (M4 Pro):
  the full-scan planning step used 210–250 CPU-seconds every 30 seconds for
  about 4 minutes. Its ~1 GB working set sat above the 512 MB soft memory limit,
  and the Go garbage collector may then use up to half of all cores. The daemon
  now runs on at most 2 cores (which also bounds the collector) and at low
  priority (nice 10, inherited by Kingfisher and osquery), so macOS gives the
  CPU to the user's apps first.
- **Kingfisher used every core.** It defaults to one scan thread per core (12 on
  an M4 Pro). It now runs with `--jobs 2`.
- **The installer could kill unrelated processes.** It ran
  `pkill -f "sandwalk daemon"`, which matches any process whose command line
  contains that text. It now matches only `/opt/sandwalk/bin/sandwalk daemon`.

Scans take longer in wall-clock time; they no longer compete with builds,
emulators or the UI.

# Sandwalk v1.4.46 — installs reach the dashboard within 10 minutes, nothing dropped

## Fixed

- **Single-project package signals are queued, not dropped.** In 1.4.45 a
  signal (one project's `node_modules`, one pip/brew/cargo receipt, one editor
  extension) that arrived while two handlers were busy was thrown away, so the
  install only showed up after the daily inventory. Signals now wait in a
  queue: still at most two handlers at a time, every signal is handled, and a
  path already waiting is not queued twice. The queue holds at most 1000
  distinct paths; past that the oldest waiting path is dropped (logged once)
  and the daily inventory covers it.
- **Fewer lockfiles ignored.** 1.4.45 skipped lockfiles under any `build/`,
  `dist/`, `out/`, `target/`, `Pods/` or `.next/` folder, which also hid real
  projects living in a folder with that name (e.g. `~/build/my-app`). Only
  folders that are always caches or temp copies are skipped now: `/tmp`,
  `/var/folders`, `size-reports/`, `.pub-cache/_temp/`, `DerivedData/`,
  `.gradle/`, `.dart_tool/`, `Library/Caches/`, `node_modules/.cache/`.
- **OS version read once.** Every upload ran `/usr/bin/uname`; it is now read
  once per daemon start (it cannot change without a reboot).

Together with 1.4.45's 10-minute limit on whole-home re-scans, inventory
changes now reach the dashboard within 10 minutes, with nothing dropped.

# Sandwalk v1.4.45 — the agent no longer slows down developer Macs

## Fixed

- **Memory, CPU and swap on busy Macs.** Reported from an M4 Pro dev Mac on
  1.4.44: the daemon at 11 GB (mostly compressed) after 3.6 days, swap 97%
  full, Android emulators failing to boot. Measured on a second Mac: 244
  `system_profiler` launches in 2 minutes; 550 MB and 193 threads after a day.
  - The Full Disk Access check ran `system_profiler` on every file the watcher
    scanned — about twice a second on a dev Mac. It now runs at most every 10
    minutes.
  - Each lockfile change (pubspec.lock, Podfile.lock, go.mod…) re-scanned the
    whole home folder on a new, unlimited goroutine, so one Flutter build
    started dozens of overlapping scans. Now at most one per kind per 10
    minutes, merged; lockfile copies in build output, caches and temp folders
    are ignored. Single-project signals run at most two at a time.
  - 512 MB soft memory limit, so the daemon returns memory to macOS.
- **The log is rotated.** Daily or at 50 MB, gzip-compressed, kept 30 days.
  It was never rotated (447 MB on one Mac, 99% a line written once per
  `system_profiler` launch).
- **Upgrade cleans up.** An oversized log is cut to its last 20 MB of real
  lines and compressed; leftover self-update packages in `/tmp` are deleted;
  the daemon restarts, which frees the memory it was holding.

# Sandwalk v1.4.44 — software rows no longer render blank

## Fixed

- **Apps with an invisible name showed as blank rows on the Software page.**
  Apple's `MediaRemoteUI.app` and `MediaRemoteUIService.app`, present on every
  Mac, set `CFBundleDisplayName` to a single U+200E (left-to-right mark). The agent
  skipped only names equal to `""`, and the consumer's `str.strip()` keeps
  U+200E because it is a format character, not whitespace. The result was one
  blank-looking row per machine , and because the mark sorts
  before every letter, they filled the top of the default All Installs list.

  The apps query takes `display_name` first and skips it only when it is
  `''`, so the invisible display name won over `bundle_name`.

  - **Agent:** a name made only of whitespace, control (Cc) or format (Cf)
    characters now falls back to the bundle identifier, then the last segment
    of the install path; with neither, the row is skipped as before. The row id
    is built from the reported name, so the old invisible-name rows drop out of
    the key list and are reaped on the next inventory sync.
  - **Consumer:** the same fallback is applied to the stored name for agents
    that still send the invisible name. The row id is still hashed from the raw
    name, so it keeps matching the agent's key list byte for byte.
  - **Dashboard:** any name with no visible character renders as the bundle id,
    path, or `(unnamed)` — never an empty cell.

## Added

- Tests for the agent fallback (`itemName`, `toItems`).

# Sandwalk — Google sign-in is the only way in

## Added

- **`./deploy.sh` — one script, two targets.**

  `./deploy.sh local` runs the whole stack on the machine: SQLite at
  `.local/sandwalk.sqlite`, a generated `SECRET_KEY` that survives restarts,
  password login, and no AWS or Docker anywhere. It binds `127.0.0.1`, never
  `0.0.0.0` — a password-authenticated server has no business being reachable
  from whatever network the laptop is on. `--build` serves the built bundle
  instead of the Vite dev server.

  `./deploy.sh prod` builds the dashboard without the local-auth flag, refuses
  to continue if the resulting bundle still contains the local sign-in form,
  builds a `linux/amd64` image, pushes to ECR, then runs `terraform plan` and
  waits for an explicit `y` before applying. The image tag is passed as a
  Terraform variable, so the task definition revision is always produced by
  Terraform and never by `aws ecs update-service`. It finishes by waiting for
  the service to reach a steady state rather than reporting success the moment
  the API accepts the change.

- **`APP_ENV` — password login exists only for local development.**

  Google OAuth cannot complete a redirect against a loopback host without a
  per-developer client registration, so local runs previously needed either a
  real SSO client or `VITE_SKIP_AUTH` — and an auth bypass is the thing that
  ends up deployed by accident.

  `APP_ENV=local` enables HTTP Basic. Anything else does not. The gate fails
  closed in **both** directions and the server refuses to start rather than
  warn: `ADMIN_PASSWORD` set while `APP_ENV != local` is a crash, and
  `APP_ENV=local` without `ADMIN_PASSWORD` is also a crash. Terraform now sets
  `APP_ENV=prod` explicitly on the task definition, so a stray password reaching
  production stops the service instead of quietly becoming a backdoor.

  The local password is not a second class of principal: it resolves to
  `LOCAL_ADMIN_EMAIL` (seeded into `admin_users` by the local target), so the
  role check is the same single lookup in both environments. The old
  `via == "basic"` implies-admin shortcut is gone for good.

  In the dashboard the sign-in form reads a build-time constant directly, so it
  is tree-shaken out of a production bundle — verified by grepping the built
  asset, and the prod target of `deploy.sh` re-checks it before every push.

## Changed

- **HTTP Basic Auth removed from the server, the dashboard and the CLI.**
  A single shared password guarded every admin route as a fallback behind SSO.
  It never expired, identified nobody, and could not be revoked for one person —
  so an action taken with it landed in the audit log attributed to the literal
  string `admin`. Every human principal now arrives via Google SSO, either as a
  browser session cookie or as a short-lived CLI token minted by `sandwalk
  login`, and both carry an email that is role-checked against `admin_users` on
  every request.

  `server/auth.py` loses `ADMIN_USER`, `ADMIN_PASSWORD`, the `HTTPBasic`
  dependency and the startup check that killed the process when the password was
  unset. Unauthenticated requests now return a bare 401 with no
  `WWW-Authenticate: Basic` header, so browsers no longer offer a native password
  prompt that could never succeed. The dashboard stops writing `admin_user` /
  `admin_pass` into `sessionStorage` and relies on the session cookie.

  The agent key (`X-Agent-Key`) is untouched — it is a machine credential, not a
  human one, and is still refused by `require_human_admin` and
  `require_settings_admin`.

  `ADMIN_PASSWORD` is dropped from the ECS task definition, the
  `sandwalk/dashboard` Secrets Manager payload and `variables.tf`. Applying this
  rotates the secret version and forces a new task definition revision.

  **Operational note:** Basic Auth was the documented break-glass. If Google SSO
  becomes unavailable there is no longer a human path into the dashboard;
  recovery is the maintenance Lambda (`POLICY_ADMIN_KEY` / `/admin/maintenance`),
  which is unaffected.

# Sandwalk v1.4.43 — FDA status stops contradicting itself

## Fixed

- **`fda_granted` was frozen at a startup value while `fda_detail` stayed live.**
  The fleet list showed "no FDA" for machines whose machine page showed every
  module granted. Both fields ultimately read the same `pppcGrants()` probe, but
  `fdaGranted()` memoised behind a `sync.Once` while `fdaDetail()` re-probed on
  every upload — so the verdict reflected whatever the daemon saw once, at boot,
  and never re-evaluated for the life of the process.

  `system_profiler SPConfigurationProfileDataType` is slow and frequently not
  ready at boot; when it returns nothing the code falls back to a live probe, and
  a DENIED result then stuck permanently. On 2026-08-31 that made **9 of 284
  machines** report no FDA while all three binaries were in fact granted —
  burying the single machine that genuinely had no access under nine false
  alarms. The error direction was at least safe: it under-reported coverage
  rather than over-reporting it.

  Both fields now come from one `fdaStatus()` call, so the verdict and the detail
  are computed from a single probe and cannot disagree. The `sync.Once` saved
  nothing in any case — `fdaDetail()` already ran `system_profiler` on every
  upload, so the memoised caller avoided no work.

- Removed the now-unused `fdaGranted()`, `fdaDetail()`, `sandwalkProfileInstalled()`
  and the `grantState` enum.

## Added

- Tests pinning the invariant that broke: a detail map whose every entry is true
  can never accompany a DENIED verdict, and `pppcBinaries` must match the three
  binaries the PPPC profile actually covers — if it gains a fourth without a
  profile update, every machine reports DENIED.

# Sandwalk v1.4.42 — CLI login no longer puts a token in the URL

## Fixed

- **The API token no longer travels in a URL.** `sandwalk login` used to receive
  its credential as `http://127.0.0.1:<port>/cb?token=<12h admin token>`, which
  wrote a full-privilege token into browser history on every login, readable by
  any extension or anything else that can see visited URLs.

  The browser now receives only a **60-second code**, bound to a PKCE-style
  S256 challenge (RFC 7636). The CLI keeps the verifier in memory and exchanges
  code plus verifier for the token over `POST /auth/cli/exchange`, so the token
  is returned in a response body the browser never sees. A code lifted from
  history or from a local listener is useless without the verifier.

  The challenge is **required**: accepting a request without one would mean
  silently falling back to the vulnerable flow, so older agents get an explicit
  "update and log in again" instead.

- **CLI tokens and session cookies are no longer interchangeable.** Both were
  minted by the same signer under the same salt, so each was accepted verbatim
  in the other's place. This was never privilege escalation — `is_admin_email()`
  is resolved per request from the payload, so a viewer's cookie replayed as a
  bearer token remained a viewer — but two things were wrong with it:

  `CLI_TOKEN_MAX_AGE` is env-tunable while `COOKIE_MAX_AGE` is fixed at 12h.
  Raising the former, an ordinary-looking change, would have made **expired**
  session cookies valid API credentials for the difference. Expiry would have
  stopped applying with nothing in the code hinting at the coupling.

  They also have different exposure surfaces: an httpOnly cookie is meant to be
  unreadable by scripts and to stay in a browser; a token on disk is readable by
  any process running as the user. Interchangeability let each escape the
  context it was designed for.

  They now use distinct salts (`sw-cli-token`, `sw-cli-code`, `sw-session`), so
  a cookie fails signature verification rather than merely failing a check, and
  `read_cli_token` additionally requires `typ=="cli"`.

  **Existing CLI tokens are invalidated — run `sandwalk login` again.**

## Added

- Admin status is re-checked at code-exchange time, not only at redirect time.
  The two are seconds apart, but a credential's role should be authoritative at
  the moment it is issued.

# Sandwalk v1.4.41 — auto-update can no longer strand a machine

## Fixed

- **A stalled update download parked the daemon's poll loop forever.**
  `download()` used `http.Get` — that is `http.DefaultClient`, which has **no
  `Timeout`** — and `io.Copy` with no read deadline. It ran synchronously on the
  goroutine that owns `pollLoop`, so a connection that went quiet mid-transfer
  blocked rescan checks and update checks permanently. The process stayed alive
  and kept scanning and uploading inventory from its other goroutines, so the
  machine looked healthy while silently pinning itself to its current version.
  A hang logged nothing at all, which is why it survived six releases.

  Confirmed in the config-Lambda logs, not inferred: for eight machines between
  2026-08-26 and 2026-08-28, the last poll ever recorded is the first
  `needs_update=True` they received, then silence — while the same daemon went
  on ingesting for up to 45 hours afterwards. Most of the machines told to
  update in that window carried on polling normally, so this was an
  intermittent stall rather than a broken update path.

  The download is now bounded three ways, because a flat timeout would abort
  healthy slow transfers as readily as hung ones: 30 s to first byte, **90 s
  with zero bytes received** (the check that actually catches a hang — a stalled
  socket reads nothing but never errors), and a 30 min absolute ceiling. It
  writes to `<pkg>.part` and renames on success, so a truncated file can never
  be handed to `installer`, and a non-200 (an expired presigned URL, say) is now
  an error instead of a zero-byte package.

- **Download and install moved off the poll goroutine**, guarded by an in-flight
  flag so a slow transfer cannot stack a fresh 40 MB fetch on every 5-minute
  tick. Update checks now continue during a download.

- **Admin rescans no longer block auto-update.** `sweep()` and
  `revalidateFiles()` also ran inline on the poll goroutine; a full sweep is
  minutes to hours, and auto-update was stalled for all of it. The `inventory`
  scope was already async for exactly this reason — the other two now match.
  Each branch fulfills its own rescan on completion, so "fulfilled" still means
  the work finished, and a single in-flight guard prevents duplicate rescans.

## Added

- Auto-update now logs the bytes transferred and elapsed time on success, and
  logs every failure including the stall case. Previously a hang was invisible
  from both ends.

## Build

- **Kingfisher re-pinned to MongoDB's official 1.113.0 release**
  (`8195131b…`), and the binary is now vendored under `vendor/` rather than
  taken from `/opt/homebrew`.

  Same Kingfisher version as every build before it — **no scanner behaviour
  change**. What changed is where the pin points. The previous hash was
  Homebrew's 1.113.0 *bottle*, which Homebrew rebuilds and relocates, so it
  could never be reproduced from an official source. When `brew upgrade` moved
  the host to 2.0.0 the pinned binary simply vanished and the build refused to
  run — correctly, but unrecoverably. The new hash matches the
  `CHECKSUM-darwin-arm64.txt` MongoDB ships inside their own release tarball.

# Sandwalk v1.4.40 — CLI API access is admin-only, and attributable

## Changed

- **`sandwalk login` now requires admin.** The CLI token is a full-privilege API
  credential — it does everything the shared `ADMIN_PASSWORD` does, verified
  route by route, because it exists to replace it. Issuing one to a viewer would
  put a long-lived credential on a laptop that grants strictly less than the
  browser session which minted it: complexity without benefit. Viewers use the
  dashboard, where the same read-only data already is.

  A non-admin gets a 403 naming their address and telling them how to request
  access, rather than a token that silently fails on every useful call.

- **The audit trail names the person.** `_actor()` only inspected the SSO cookie,
  so a CLI caller fell through to `basic@<ip>` — the endpoint that aggregates
  live credentials across the fleet could not say who had run the query. It now
  reads the bearer token first, since that carries an email and a session does
  not exist for CLI calls:

      actor=admin@example.com (cli)     a person
      actor=shared-password@10.0.0.1       the shared credential, unattributable

  The second form is what deprecating `ADMIN_PASSWORD` removes.

## Added

- **VPN pre-flight on `sandwalk login`.** The dashboard may only be reachable
  on a private network, so off-network the browser never
  arrives and the CLI waited the full three minutes before reporting a timeout —
  which does not tell the operator the one thing they need to know. It now fails
  in seconds against `/health` with the actual cause.

# Sandwalk v1.4.39 — Browser SSO for API access, and admin roles

## Added

- **`sandwalk login` — browser SSO for the API.** Calling the Sandwalk API meant
  sending the shared `ADMIN_PASSWORD`: one credential, never expiring, identifying
  nobody, and ending up in shell history. `sandwalk login` opens a browser,
  completes Google SSO, and stores a short-lived token scoped to one person.

      sandwalk login     sign in, store a 12-hour token in ~/.sandwalk (0600)
      sandwalk whoami    who you are, what role, how long left
      sandwalk token     print the bearer token for curl and scripts
      sandwalk logout    remove local credentials

  Loopback flow rather than device-code: this runs on an operator's laptop where
  a browser exists, so there is no server-side device state to keep. The listener
  binds 127.0.0.1 on an OS-assigned port, and the server only ever redirects a
  token to a loopback address — an open redirect here would hand a working API
  token to any host an attacker named.

- **Admin and viewer roles.** Every person who could sign in was previously a full
  admin: able to export every secret in the fleet, rewrite scanning policy for 281
  machines, and delete all findings. Viewers now keep findings, machines, software
  and impact; admins additionally get settings, exports, deletes and fleet rescans.

  Membership lives in `admin_users` and is managed from Settings, so granting
  access no longer needs a deploy. The role is looked up per request rather than
  baked into the token — one extra primary-key lookup, in exchange for revocation
  taking effect immediately instead of whenever the token expires.

  Two lockout guards: the last admin cannot be removed, and nobody can remove
  themselves. The admin UI is admin-gated, so an empty table would be
  unrecoverable without a redeploy.

  The agent key is deliberately not a role principal. It is deployed to ~281
  laptops and identifies nobody, so it can never satisfy an admin check.

## Fixed

- **`SECRET_KEY` no longer falls back to a default.** It was
  `os.getenv("SECRET_KEY", "change-me-in-production")` — a value present in the
  source. It signs session cookies and now also CLI API tokens, so a default
  would let anyone forge either. It fails closed at startup, matching
  `ADMIN_PASSWORD`.

# Sandwalk v1.4.38 — Per-binary Full Disk Access reporting

## Fixed

- **`fda_granted` only ever checked one of the three granted binaries.** The PPPC
  profile grants Full Disk Access to `sandwalk`, `kingfisher` and `osqueryi`, and
  MDM can scope those independently. The installed-profile check asked whether the
  substring `"/opt/sandwalk/bin/"` appeared anywhere in the profile dump, which is
  true if ANY ONE of the three paths is present — so a profile covering only the
  daemon reported a clean grant. The live probe had the same blind spot: it opens
  `/Library/Application Support/com.apple.TCC/TCC.db` from the daemon's own
  process, which says nothing about the other two binaries.

  The failure mode was silent. `osqueryi` losing its grant would leave
  `fda_granted` reporting true while software inventory quietly fell back to
  whatever is readable without FDA — no `safari_ext`, no `chrome_ext_*`, no
  `firefox_addon`, no `login_item` — with nothing in the dashboard to say why.

  Each binary's full path is now matched individually, and `grantPresent`
  requires all three.

## Added

- **`fda_detail`** — a per-binary grant map, e.g.
  `{"sandwalk":true,"kingfisher":true,"osqueryi":false}`, so a false
  `fda_granted` names which binary is missing instead of just raising an alarm.
  `fda_granted` is now the AND of this map rather than the daemon's own access.

  Reported via `MachineInfo.fda_detail` and stored in `machines.fda_detail`
  (schema v4). Absent for agents below this version, and the server tolerates
  NULL, empty, malformed and non-object values on read.

  The profile list is still preferred over live probes because it is readable
  WITHOUT Full Disk Access — the TCC override store is not, which would make the
  check a chicken-and-egg — and because it reflects live MDM state rather than
  cached grants that survive until the next restart.

# Sandwalk v1.4.37 — Key-list reaping actually reaps (source grouping fix)

## Fixed

- **The key-list reconcile never reaped for ~75% of the inventory.** The agent
  grouped uploads by *collector* — `osquery`, `manifest` — and sent that name as
  `key_source`. The server reaps with `WHERE source=%s` against the package's
  real ecosystem (`apps`, `python_uv`, `homebrew_formula`, `cocoapods`, …). No
  row has ever had `source='osquery'`, so the query matched an empty set, the
  set difference was empty, and the reap returned 0 every time. Measured over 90
  minutes of production: `osquery` hundreds of thousands of keys → 0 reaped, `manifest` over a hundred thousand
  keys → 0 reaped, while `npm_packages` (whose collector name happens to equal
  its source) reaped 54,906. Consequence: uninstalled software stayed listed as
  installed indefinitely, which made Impact Analysis report machines as affected
  by packages they had removed, and drove the monotonic table growth that put the
  working set past the instance's RAM.

  The agent now merges every collector's output *before* grouping, and sends one
  key list per real `source`.

- **Overlapping sources would have reaped each other.** `CollectManifests` emits
  `npm_packages` and `go_module`, the same sources as the dedicated npm and Go
  collectors. Grouping per collector would have had the manifest key list reap
  every row the npm sweep had just affirmed. Merging first makes that impossible;
  a source is reapable only if *every* collector contributing to it succeeded.

- **A reaped row could never come back.** `_keylist_reconcile` computed
  `gone = installed − keys` and never looked at rows that were in the key list but
  already marked `removed`. The agent's on-disk id cache meanwhile stopped it ever
  resending them. One transient reap was therefore permanent. The server now
  resurrects any row the agent still reports, for every agent version.

## Added

- **Per-source completeness.** `inventory.Collect` returns which sources it fully
  enumerated. A failed osquery query marks its declared sources unreapable for
  that cycle, so a truncated view uploads rows without a key list rather than
  deleting live data. `InventoryQuery.sources` declares what a query can emit —
  read from the S3 policy, so reaping can be enabled per source without a new pkg.

- **Reap gated on agent version.** The server reaps only for agents at or above
  `REAP_MIN_AGENT_VERSION` (default 1.4.37). Every older agent keeps today's
  behaviour exactly — inserts and resurrections still apply, nothing is ever
  removed. This bounds the blast radius to the beta cohort.

- **Reap circuit breaker.** A reconcile that would remove more than
  `REAP_MAX_FRACTION` (30%) of a source, and more than 50 rows, is refused and
  logged as an error. A correct run reaps a handful; reaping most of a source
  means the agent's view was truncated.

- **swID divergence check.** Every changed row's id must appear in the key list
  the agent sent alongside it. If the server recomputes one and it is missing,
  the agent and server md5 inputs have drifted and the difference is garbage
  rather than a removal list — the whole source is refused.

- **Key-list payload budget.** API Gateway forwards the body straight to SQS,
  which hard-caps at 256 KB; an oversized body is rejected and retried forever.
  A key list over 200 KB now uploads its rows without keys, costing a reap cycle
  instead of the upload.

# Sandwalk v1.4.36 — Fix duplicate machine records from misresolved console user

## Fixed

- **Duplicate machine records.** `consoleUser()` falls back to
  scanning `/Users` when `/dev/console` and `scutil` cannot name the logged-in user —
  which is the normal state at boot, before anyone logs in. That fallback returned the
  FIRST directory `os.ReadDir` handed back, and `ReadDir` returns entries sorted, so it
  returned whichever home directory sorted first alphabetically rather than the machine's
  actual owner. On any laptop carrying a leftover or imaged home directory that sorted
  early, the wrong name was returned, cached for the life of the process, and fed into
  `MachineID = uuid5(hostname + ":" + user)` — minting a second machine row for the same
  laptop that then accumulated its own findings and inventory.

  In production this attributed several machines to one or two users and to another purely because
  their usernames sort near the top of `/Users`.

  Two changes:

  - `humanUnderUsers` now returns "" when more than one human home directory exists,
    and logs the candidates. A wrong identity is worse than no identity: no identity
    makes the caller retry, a wrong one is cached and silently forks the machine's
    history.
  - The `/Users` scan and `user.Current()` are no longer cached. Only `/dev/console`
    and `scutil` are authoritative. Leaving inference uncached keeps
    `MachineIDResolved()` false, so the existing 30-second retry loop in the daemon
    actually waits for a real console session instead of being satisfied by a guess.

  Regression tests cover both the ambiguous and single-candidate cases.

# Sandwalk v1.4.35 — Stop re-scanning and re-uploading on every install

## Fixed

- **Baseline no longer runs on every daemon start.** `sweep("baseline")` was called
  unconditionally at startup — every upgrade, reboot and launchd restart — despite a
  comment claiming it only ran on first install. Combined with a full inventory upload
  that meant a fleet-wide version bump re-scanned hundreds of machines and re-upserted hundreds of thousands of
  rows at once. A baseline now runs only when warranted: manifest empty (genuine first
  install), detection ruleset changed, or more than 7 days since the last one.

- **State seeding.** On the first start after upgrading to this build the state file
  does not exist yet, but the manifest does — and a populated manifest is proof a
  previous version already baselined the machine. That fact is recorded instead of
  redoing the work, so shipping this release does not itself trigger the fleet-wide
  baseline it exists to prevent.

## Added

- **Key-list inventory protocol.** The agent now sends the id of every package it sees
  for a source, plus full rows only for ids the server has not been told about. The
  server reaps by set difference. An unchanged package costs ~33 bytes in a list
  instead of a full row and a write — and because `scan_id` and both timestamps change
  on every upsert, the old protocol rewrote every row even when nothing had changed.
  Replaces the per-source content hash, which was all-or-nothing: one `npm install`
  flipped the hash and re-uploaded all ~1,500 npm rows.

  The consumer accepts both protocols simultaneously, so a mixed fleet works and this
  can be beta-tested without moving everyone.

- **Daily inventory refresh** with its own anchor (`last_inventory`). Inventory
  previously ran only at daemon startup; with uploads gated, a long-running machine
  would otherwise never re-report software that no watcher covers.

# Sandwalk v1.4.34 — Critical: upload retry amplification fix

## Fixed

- **Upload retry amplification (critical)**: The retry queue doubled itself on every
  failed cycle. `Queue.flush()` called `Client.Upload()`, which re-enqueues on failure
  via `queue.Add()` — so a failed payload was retained twice: once in flush's
  `remaining` slice and once by the re-enqueue. Sustained upload failure grew the
  queue exponentially (1 → 2 → 4 → 8 …) every 30 seconds.

  In production this turned a single `realtime` watcher event from one machine into
  **37,000+ identical uploads over three days**, saturating the ingest queue and
  blocking legitimate findings from every other machine. The duplicate burst also
  caused the consumer Lambda to deadlock against itself with
  `1205 Lock wait timeout exceeded`, filling the DLQ.

  `flush()` now calls the new `Client.UploadNoEnqueue()`, which sends without
  re-queuing. `Upload()` is unchanged for first-attempt callers.

- **Retry queue is now bounded** at 64 payloads (`maxQueuedPayloads`). The oldest are
  dropped once the cap is reached. An unbounded queue is a liability regardless: it is
  written to disk on every change and replayed in full on every tick. A dropped payload
  costs freshness, not data — findings are re-discovered by the next scan.

- **Cap applied on load, not just on enqueue.** A daemon that had already amplified
  its queue to tens of thousands of payloads would otherwise read every one back off
  disk at startup and flush them all — so upgrading to the fixed build would not have
  stopped the flood it was meant to stop. `load()` now keeps only the newest 64 and
  rewrites the file so the excess is dropped permanently.

- Regression tests added (`internal/uploader/queue_test.go`) covering the doubling,
  the enqueue cap, the on-load truncation, and that first-attempt `Upload()` still
  enqueues on failure.

# Sandwalk v1.4.33 — New watchers + git/machine finding deduplication

## Added

- **VS Code / Cursor / Windsurf extension watcher**: Installing or updating an editor extension now triggers an immediate inventory upload. Watches `~/.vscode/extensions/*/package.json` and `~/.cursor/extensions/*/package.json` (depth-1 only — bundled node_modules inside extensions are not matched).
- **Cargo global crate watcher**: `cargo install` / `cargo uninstall` now triggers an immediate inventory update. Watches `~/.cargo/.crates.toml` which cargo rewrites atomically on every global install.

## Fixed

- **git/machine finding deduplication**: When the same secret appears in both a live file and git history, only the git finding is kept. The git finding is the higher-severity signal — it survives file deletion and forces the correct remediation (rotate + scrub history). The machine finding was previously shown alongside it as a duplicate.

---

# Sandwalk v1.4.32 — Fix drop-hash upload loop

## Fixed

- **Drop-hash flood fixed**: When a file containing a previously-rotated secret
  was modified (autosave, log rotation, etc.), the watcher re-reported the same
  drop hash to the server on every file event, causing a queue flood. The fix
  checks the local DB before generating drop hashes — if a hash is already
  `status='rotated'` locally, it is not re-reported.

---

# Sandwalk v1.4.25 — Blank machine prevention

## Fixed

- **Hostname resolved before registration**: `os.Hostname()` can return `""` briefly after a `.pkg` install restarts the daemon before the OS network stack is fully up. Daemon now waits up to 30s for a non-empty hostname before registering, identical to the consoleUser() retry.
- **Lambda rejects blank/dummy registrations**: Consumer Lambda now refuses to create machine records with blank, `"unknown"`, `"localhost"`, or `"unknown-host"` hostname/username — permanently preventing the phantom entries that required manual "Cleanup blank registrations" in the dashboard.

---

# Sandwalk v1.4.22 — Ecosystem gap fixes + Python collector consolidation

## Added / Fixed

### Software inventory — new ecosystems
- **pyenv Python packages**: `~/.pyenv/versions/*/lib/python*/site-packages` now scanned at baseline. Previously completely blocked (`.pyenv` in secret scanner skipDirNames — irrelevant to inventory which uses direct globs).
- **asdf/mise Python**: `~/.asdf/installs/python/*/lib/python*/site-packages` and `~/.local/share/mise/installs/python/*/...` added as baseline roots.
- **Conda/Mamba packages**: Walks `~/miniforge3`, `~/miniconda3`, `~/anaconda3`, `~/.conda/environments.txt`-listed envs. Reads per-package JSON from `<env>/conda-meta/`. Source: `conda_package`.
- **CocoaPods** (`Podfile.lock`): Parser added + watcher case. `pod install` now detected in real-time.
- **Dart/Flutter pub** (`pubspec.lock`): Parser added + watcher case. `flutter pub get` now detected in real-time.
- **Nix flakes** (`flake.lock`): Parser added + watcher case. `nix flake update` now detected in real-time.
- **go.mod watcher**: `go.mod` changes now trigger inventory alongside `go.sum`. Catches `replace` directives and new requires before `go mod tidy`.
- **Gemfile.lock + composer.lock watcher**: `bundle install` and `composer install` now detected in real-time (parsers existed, watcher cases were missing).
- **macOS PKG install history**: `package_install_history` osquery table now queried. Provides forensic audit log of every `.pkg` run on the machine.

### Refactor
- **Python collectors consolidated**: `collectUVTools`, `collectHomebrewPython`, `collectPipxVenvs` replaced by single `collectPythonPackages()` with pattern-driven root list. Adding a new Python tool path is now one line. No per-tool functions.

---

# Sandwalk v1.4.21 — Global npm install watcher fix

## Fixed

- **`npm install -g` now detected in real-time**: Global npm packages go to `/opt/homebrew/lib/node_modules/`. Two bugs blocked detection: (1) `/opt/homebrew/lib` is in the secret scanner's skip list — events there were dropped before reaching inventory handling; (2) npm v7+ writes `.package-lock.json` (dot-prefixed) as the global lockfile, which was not in our signal file list. Both fixed: `.package-lock.json` added to PackageManagerSignal (which bypasses skip rules) and to the watcher's inventory handler.

---

# Sandwalk v1.4.20 — Software inventory gap fixes (reference-tool parity)

## Added

- **Go module cache (`~/go/pkg/mod`)**: Inventory now processes `go.mod` files alongside `go.sum`. Modules installed globally via `go install` (golangci-lint, buf, etc.) now appear even when they're not in any project's go.sum. The inventory scanner has its own skip rules separate from the secret scanner — the Go module cache is correctly excluded from secret scanning but included in inventory.
- **Homebrew formula Python venvs**: Packages bundled inside Homebrew formula private venvs (e.g. `awscli`'s internal boto3, `pipx`'s internal pip) are now inventoried. osquery `python_packages` found ~5 of these; we now find ~127. Reads RFC-822 `METADATA` files directly, same approach as the reference inventory tool.
- **pipx venvs baseline**: `~/.local/share/pipx/venvs/` is now scanned at baseline inventory time, not just via the real-time watcher.
- **Cursor / Windsurf / VSCodium extensions**: Extensions for VS Code forks are now inventoried. osquery `vscode_extensions` only covers VS Code proper. Source labels: `cursor_ext`, `windsurf_ext`, `vscodium_ext`.
- **Cargo crates**: `~/.cargo/registry/src/` is now scanned for installed Rust crates. Reads `Cargo.toml` `[package]` section. Source: `cargo_crate`.
- **MCP servers from Claude plugins marketplace**: `~/.claude/plugins/` is now walked recursively for `*.mcp.json` files. Previously only 4 of 26 MCP servers on this machine were found; now finds all 26.

---

# Sandwalk v1.4.19 — sandwalk status reads local DB

## Fixed

- **`sandwalk status` no longer requires dashboard/VPN**: Previously fetched findings counts from the dashboard API, failing with "not reachable (VPN required)" when off-network. Now reads entirely from the local SQLite DB at `/var/db/sandwalk/` — same source as `sandwalk findings`. Shows hostname, open finding count with severity breakdown, and confirmed active count. Works anywhere, no auth needed.

---

# Sandwalk v1.4.18 — Homebrew cask real-time detection (complete fix)

## Fixed

- **Brew cask installs now actually detected in real-time**: v1.4.17 added Caskroom to the watcher path but missed two other bugs. Full fix: (1) `PackageManagerSignal` now recognises `/opt/homebrew/Caskroom/` so FSEvents routes to inventory handling instead of secrets scanning; (2) `parseBrewReceipt` now reads version from `source.version` in the JSON instead of the directory name (cask receipts live at `.metadata/INSTALL_RECEIPT.json` so the directory name was `.metadata` not the version); (3) source is correctly tagged `homebrew_cask`. All three bugs needed to be fixed for a brew cask install to appear in the dashboard in real time.

---

# Sandwalk v1.4.17 — Homebrew cask real-time detection

## Fixed

- **Brew cask installs now detected in real-time**: The watcher only watched `/opt/homebrew/Cellar/` (formulas). Casks (Firefox, Chrome, VS Code, etc.) install to `/opt/homebrew/Caskroom/` — never watched before. Now both paths are monitored. Source correctly tagged `homebrew_cask` for cask receipts.

---

# Sandwalk v1.4.15 — Git scan timeout & deleted-file batch reconcile

## Fixed

- **`git log -S` now times out after 30s**: Previously a single pickaxe call on a large repo could block a watcher goroutine slot indefinitely, eventually freezing all real-time scanning. Both the pickaxe pass and the fallback `git log -1` are now bounded by a 30-second context deadline.
- **Deleted-file reconcile no longer makes N sequential HTTP calls**: `handleDeleted` previously called `scanner.Reconcile` per path — one HTTP round-trip per deleted file — holding the scan lock the entire time. 10,000 deleted files (e.g. a `node_modules/` removal) could block scanning for hours. Now collects all removed hashes from SQLite in a single pass and uploads in batches of 500, typically one HTTP call regardless of how many files were deleted.

---

# Sandwalk v1.4.14 — Security & reliability fixes

## Fixed

### Critical
- **Manifest no longer advances when Kingfisher fails**: Previously if the scanner errored mid-sweep, all files in that batch were marked as scanned in the manifest and skipped permanently on future sweeps. The manifest now only advances when the scan succeeds — files stay dirty and are retried on the next sweep.
- **Re-validate now works**: The rescan Lambda was missing the `files` field in its response for `scope=revalidate`, causing the agent to immediately fulfill the request without re-scanning anything. Re-validate from the dashboard now correctly returns open findings to the agent for re-checking.

### High
- **RDS credential rotation no longer causes Lambda outage**: The consumer Lambda cached DB credentials indefinitely. After AWS Secrets Manager rotated the RDS password, the Lambda would fail to reconnect until the container recycled. Cached credentials are now cleared alongside the connection on failure so fresh credentials are fetched from Secrets Manager on the next attempt.
- **Watcher semaphore fixed**: `scanSem` was a package-level variable shared across watcher restarts. In-flight goroutines from a crashed watcher held semaphore slots in the new watcher instance, eventually filling all 8 slots and silently dropping every FSEvents event. Semaphore is now per-`Watcher` instance.
- **Auth bypass removed**: When `GOOGLE_CLIENT_ID` was not set, `require_admin` returned immediately, leaving every dashboard endpoint (findings, deletions, policy, exports) open with no credentials. Google SSO is now skipped only for the SSO check — Basic Auth and agent key are always enforced.
- **Hardcoded credentials removed from agent binary**: `adminUser="admin"` and `adminPass="changeme"` were compiled into every agent binary shipped to the fleet. CLI commands now authenticate using `X-Agent-Key` read from `/opt/sandwalk/agent-key` or `AGENT_KEY` env var. `ADMIN_PASSWORD` on the server is now required at startup.
- **Machine identity stabilised at startup**: The daemon now retries resolving the console user for up to 30 seconds at startup. On a freshly booted machine `/dev/console` may not have an owner yet, causing `MachineID()` to return a transient UUID that differs from the real one — splitting the machine into two DB records and breaking rescan delivery.

---

# Sandwalk v1.4.13 — Multi-path software inventory

## Fixed

### Software inventory now tracks all install locations per package
Previously, the agent deduplicated npm packages by `(name, version)` across all project `node_modules/` directories, keeping only the first path found and discarding the rest. A package like `typescript` installed in 3 different projects was stored as a single row with one path. Now deduplicated by `(name, version, installed_path)` — each unique install location gets its own row. The dashboard detail modal shows all locations where a package is found on the machine.

---

# Sandwalk v1.4.12 — Security & reliability fixes (beta)

## Fixed

### Security
- **Config Lambda policy endpoint now authenticated**: `GET /sandwalk/policy` previously had no auth check due to a dead variable reading the wrong env var (`PRESIGN_EXPIRY_SECONDS` instead of `AGENT_KEY`). All policy reads now require a valid agent key.
- **SPA path traversal closed**: server-side catch-all route now verifies the resolved asset path is contained within `dashboard/dist/` before serving. Previously `/../../../etc/passwd` would be served.
- **Kingfisher binary path hardcoded**: `SANDWALK_KINGFISHER` env var override removed. Allowing an env var to redirect the binary execution path was a local privilege escalation vector (daemon runs as root).

### Agent reliability
- **Watcher goroutine restarts on error**: FSEvents stream crash now triggers an automatic restart with exponential backoff (5s → 10s → … → 5min). Previously a single watcher error silently stopped real-time scanning for the daemon's lifetime.
- **Concurrent scan goroutines capped at 8**: a filesystem event burst (npm install, rsync, IDE refactor) no longer spawns thousands of simultaneous Kingfisher processes. Events beyond the cap are dropped — the daily sweep catches any files missed in real-time.
- **Watcher memory leak fixed**: debounce and lastReconcile maps are now evicted when they exceed 5,000 entries. On a long-running busy machine these maps previously grew without bound.
- **FDA status cached at startup**: `system_profiler SPConfigurationProfileDataType` (1–5s) was being called on every FSEvents file event. Now computed once via `sync.Once` and reused for the daemon lifetime.
- **Upload queue persist is now atomic**: writes to a `.tmp` file then renames atomically. Previously `os.Create` truncated the queue file immediately, so a crash mid-write permanently lost all queued findings.

### Bug fixes
- **`delete_non_active` SQL logic corrected**: was using `OR` instead of `AND NOT`, causing the machine owner's own `~/.ssh` private keys to be deleted alongside the unconfirmed findings it was supposed to preserve.
- **`scan_count` in machine list now accurate**: was hardcoded to `0` for all machines. Now derived from a subquery on the `scans` table.
- **Machine deletion no longer leaves orphaned rows**: `DELETE /api/machines/:id` now also cleans up `software`, `launchd_items`, `rescan_requests`, and `scans` for the deleted machine.
- **`underAnyRoot` prefix collision fixed**: path `/var/foobar` was incorrectly classified as under root `/var/foo`. Now requires a path separator after the prefix.
- **`OpenForFile` LIKE wildcard injection fixed**: `%` and `_` characters in file paths (e.g. `App_Name`) were treated as SQL wildcards. Now properly escaped with `LIKE ? ESCAPE '\'`.
- **`FetchPolicy` now checks HTTP status**: a 500 response with valid JSON body previously silently wiped the policy. Now returns an error on non-200.
- **`npx -p` package skip in MCP collector fixed**: `i++` inside a Go `range` loop is a no-op. Converted to an explicit index loop so the package argument after `-p` is correctly skipped.
- **Gemfile.lock parser handles multi-section specs**: blank lines between GEM/GIT/PATH `specs:` blocks no longer reset the parser, fixing undercount of gems in projects with multiple source sections.

---

# Sandwalk v1.3.49 — Security & reliability fixes (stable)

## Fixed

Same fixes as v1.4.12 above, applied to the lean (no software inventory module) stable branch.
Does not include the lockfile parser fixes (npx -p, Gemfile.lock) as those files are not in the stable build.

---

# Sandwalk v1.4.11 — Fix reconcile endpoint + manifest collection

## Fixed

### Reconcile now uses correct endpoint
1.3.58 built before the reconcile URL was merged into `/sandwalk/inventory` — it was still calling the deleted `/sandwalk/inventory/reconcile` route causing HTTP 404. Fixed: reconcile correctly POSTs to `/sandwalk/inventory` with `action: "reconcile"`.

### Manifest collection now actually runs
`CollectManifests()` (Ruby Gemfile.lock, Composer, Swift PM, agent skills, MCP) was never called from the daemon — the function existed but nothing invoked it. Now wired into `runInventory()`. First scan with this version will collect these sources.

---

# Sandwalk v1.4.10 — Dynamic package tracking (scan-ID reconciliation)

## Added

### Packages now tracked as installed/removed — not silently deleted
Full scan now uses a scan-ID per run. After uploading all packages, sends a reconcile signal listing which sources ran successfully. Server marks packages in those sources as `status='removed'` if not seen in the current scan — only for sources that completed without error, preventing false removals due to osquery failures or permission issues.

### New DB columns: `status`, `scan_id`, `last_seen`, `removed_at`
Software table now tracks package lifecycle same as findings — installed → removed with timestamp.

### CollectManifests added to full scan
Runs Ruby (Gemfile.lock), PHP/Composer (composer.lock + vendor/composer/installed.json), Swift PM (Package.resolved), agent skills (skills-lock.json), and MCP configs on every full/baseline scan.

---

# Sandwalk v1.4.9 — Supply chain inventory gap fixes (reference-tool parity)

## Fixed

### Trivial fixes
- **bun.lock watcher**: FSEvents watcher now watches `bun.lock` (text JSONC, Bun v1.1+) in addition to `bun.lockb` (legacy binary). New Bun projects were silently missed in real-time detection.
- **Homebrew `installed_on_request`**: `INSTALL_RECEIPT.json` JSON is now parsed to extract the `installed_on_request` field. Packages pulled in as transitive deps get source `homebrew_dependency` instead of `homebrew_formula` — makes surprise transitive installs visible.
- **Cline MCP config**: Added `cline_mcp_settings.json` probe path for Cline (saoudrizwan.claude-dev, most-installed AI coding VS Code extension) and Roo Code fork. MCP servers installed via these editors are now surfaced.

## Added

### New ecosystems
- **Agent skills** (`agent_skill`): Collects AI agent skill manager lock files — `~/.agents/.skill-lock.json` (global), `$XDG_STATE_HOME/skills/.skill-lock.json`, and project-local `skills-lock.json`. FSEvents watcher detects changes in real-time.
- **Swift Package Manager** (`swift_package`): Parses `Package.resolved` (v1 and v2 JSON format). All iOS/macOS developers use this. FSEvents watcher detects changes.
- **npm-shrinkwrap.json**: Added as alias for `package-lock.json` parser (identical format). Used by npm package publishers to pin their own dependency trees.
- **vendor/composer/installed.json**: Read alongside `composer.lock` as a companion probe. This is the installation receipt (what was actually unpacked) vs the resolution manifest. Supports Composer v1 (root array) and v2 (`{"packages":[...]}`).

### Enrichment fields
- **npm/pnpm/yarn/bun `has_lifecycle_scripts`**: When reading `package.json` from `node_modules/`, now checks for `preinstall`, `install`, `postinstall`, `prepare`, `preprepare`, `postprepare` in the `scripts` field. Packages with lifecycle scripts are flagged — these are the #1 npm supply chain attack vector.
- **PyPI `INSTALLER` sidecar**: When pip RECORD signal fires, reads `INSTALLER` file to identify which tool installed the package (pip, uv, pipx, poetry). Non-pip installers get source label `python_uv`, `python_pipx` etc.
- **PyPI `direct_url.json` sidecar**: If present, the package came from a non-PyPI source (git URL, local path, private server). URL stored in `extension_id` field as `direct_url:<url>`. Major supply chain signal — bypasses PyPI's security model entirely.
- **Go direct vs indirect**: `go.mod` parsing now annotates modules as `go_module` (direct dependency) vs `go_module_indirect` (transitive). Reduces noise and improves prioritization.

---

# Sandwalk v1.4.6 — Policy-controlled inventory behaviour

## Added

### All inventory settings now controlled via policy JSON (no release needed)
Added `inventory` block to `sandwalk-policies.json` (v2.6.0). Every setting has a safe default so existing agents continue to work. Controllable without a new release:
- `watcher_npm_enabled` / `watcher_pip_enabled` / `watcher_brew_enabled` — toggle each package manager watcher individually
- `collect_installed_npm` — toggle node_modules scan in full/baseline sweep
- `max_node_modules_depth` — how deep into project trees to walk (default 8)
- `inventory_batch_size` — items per API Gateway POST (default 500)
- `extra_mcp_paths` — additional MCP config file paths to probe per user

---

# Sandwalk v1.4.5 — Full scan checks actually installed npm packages

## Added

### Full/baseline scan now finds installed npm packages via node_modules
During full and baseline scans, the agent now walks for `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` / `bun.lockb` files and — if `node_modules/` exists alongside them — reads the actually installed packages from it. This is the same logic the FSEvents watcher uses in real-time, applied to the full filesystem on startup. Catches packages installed before the daemon started. Walk depth and on/off controlled by policy.

---

# Sandwalk v1.4.4 — Real-time package install detection via FSEvents

## Added

### Signal file watcher for package manager installs
The FSEvents watcher now detects when packages are actually installed. Watches:
- **npm/yarn/pnpm/bun**: lock file written last by npm → checks `node_modules/` exists (confirms real install, not git clone) → uploads installed packages
- **pip/uv**: `*.dist-info/RECORD` written after every install → reports that package
- **Homebrew**: `INSTALL_RECEIPT.json` written last into keg → reports that formula

Real-time, sub-second, only reports actually installed packages.

## Changed

### Full/baseline scan no longer runs lockfile walk
Lock file scanning (go.sum, package-lock.json etc.) removed from full scan — lock files show build-time deps, not installed packages. Signal file watcher handles real installs in real-time. Full scan now covers osquery-based inventory only (apps, extensions, homebrew, npm globals, python, pkg receipts, etc.).

---

# Sandwalk v1.4.2 — Fix inventory upload (chunking + deduplication)

## Fixed

### Inventory upload no longer fails with HTTP 413
Lockfile walk was finding ~79K raw entries (thousands of go.sum/package-lock.json deps across all projects). Inventory upload now:
1. **Deduplicates** by (name, version, source) across all lock files before uploading — same dep in 50 different go.sum files counts once
2. **Chunks** uploads into batches of 500 items — keeps each POST well under API Gateway's 10MB limit

---

# Sandwalk v1.4.1 — Lock file + MCP inventory (reference-tool parity)

## Added

### Lock file & manifest inventory
Collects installed packages from ecosystem lock files and manifests by walking user home directories — no osquery tables required. Covers:
- **npm**: `package-lock.json` (v1/v2/v3), global + project-level
- **pnpm**: `pnpm-lock.yaml` (v5/v6/v9) — line-scanner, no YAML library
- **Yarn**: `yarn.lock` (Classic + Berry)
- **Bun**: `bun.lock` (JSONC)
- **Go modules**: `go.sum` + `go.mod`
- **Ruby/Bundler**: `Gemfile.lock`
- **Composer/PHP**: `composer.lock`

### MCP server inventory
Probes known MCP config file locations per user (`~/.claude.json`, `~/.cursor/mcp.json`, `claude_desktop_config.json`, `mcp_config.json`, etc.) and extracts MCP server package names from `command` + `args`. Env block values are never recorded. Source type: `mcp_server`.

---

# Sandwalk v1.4.0 — Software inventory + dynamic query policy (beta)

## Added

### Software inventory via osquery
Bundles `osqueryi` 5.23.1 (SHA-256 pinned). On every full/baseline scan collects installed software and uploads to the API Gateway — stored in a new `software` table. Dashboard has a new **Software** page and a **Software** tab on each machine detail page. Covers: npm, Python, Chrome/Firefox/Safari extensions, VS Code extensions, JetBrains plugins, Homebrew, macOS apps.

### Dynamic inventory queries via policy
osquery SQL queries fetched from the policy endpoint — add a new package manager by updating `sandwalk-policies.json` in S3, no agent update needed.

---

# Sandwalk v1.3.48 — Infrastructure & backend improvements (stable release)

This is the stable release for the full fleet. Contains all improvements made to the
backend infrastructure, API, and dashboard. No software inventory module.

## Added

### Rescan polling merged into config fetch
The agent no longer makes a separate `GET /sandwalk/rescan/pending` call every 10 seconds.
Rescan detection now happens inside the existing policy fetch (every 5 minutes), reducing
API Gateway calls by ~30x and eliminating unnecessary polling.

### Dashboard writes policy directly to S3
The Settings → Policy editor now writes directly to S3 via the ECS task role IAM permissions
instead of proxying through API Gateway → Lambda. Removes the need for `POLICY_ADMIN_KEY`
and eliminates a public write endpoint.

### Beta channel and staged rollout
`beta_machines` is now managed via `sandwalk-policies.json` in S3 (editable in Settings →
Beta Channel). Beta machines always track `sandwalk-latest.json`; the stable fleet stays
on `STABLE_VERSION` in the config Lambda env var.

### Settings page overhaul
New tab-based Settings page with searchable machine picker for beta channel management,
full policy JSON editor with real-time validation, and per-section controls.

### Software inventory tab on machine detail
Machine detail page now has a Software tab (from 1.4.x beta) surfaced as INSTALLED/REMOVED
toggle with source filter chips and 50-item pagination.

## Fixed

- `checkUpdate()` now sends `X-Machine-ID` so beta routing works for auto-updates
- `FetchPolicy` sends `X-Machine-ID` for correct version targeting
- SQS concurrency capped at 20 (max), reserved at 100 — prevents thundering herd
- SQS visibility timeout set to 360s (Lambda timeout + buffer)
- Secrets Manager VPC endpoint SG fixed — Lambda can now reach it without timeout
- Corrupted `file_paths` JSON in findings handled gracefully (no more 500 errors)
- Dashboard QueryClient staleTime increased to 60s, no refetch on window focus

---

# Sandwalk v1.3.47 — Fix auto-update check for beta machines

## Fixed

### `checkUpdate()` now sends `X-Machine-ID` header
The background auto-update check in the daemon was not sending `X-Machine-ID` to the config endpoint, so beta machines always received the stable version and never auto-updated. Fixed to match `FetchPolicy` and `sandwalk version` which already sent the header correctly.

---

# Sandwalk v1.3.46 — Send machine ID on CLI version/update commands

## Fixed

### `sandwalk version` and `sandwalk update` now work correctly for beta users
`fetchLatest()` (used by the `version` and `update` CLI commands) now sends `X-Machine-ID` so beta machines see the correct latest version. Previously only the daemon's background update check sent the header, making `sandwalk version` always show the stable version even on beta machines.

---

# Sandwalk v1.3.45 — Send machine ID on config/policy requests

## Fixed

### Beta channel routing now works correctly
`FetchPolicy` (and the auto-update check) now sends `X-Machine-ID` on every request to the config endpoint. Previously the header was missing, so the server-side beta machine routing could not identify the device and always returned the stable version — making beta rollouts ineffective. Now beta machines correctly receive the beta version.

---

# Sandwalk v1.3.44 — Exclude /opt/mdm-agent from scan

## Fixed

### Stop probing the MDM's internal keychain DB
`/opt/mdm-agent` (the MDM agent directory) added to `skipPathPrefixes`. Kingfisher was repeatedly attempting to scan `/opt/mdm-agent/keychain-db`, which is a binary XPC-protected file. The MDM agent correctly denied access every time, generating ACL denial noise in the MDM logs. No real findings were ever possible from this path.

---

# Sandwalk v1.3.43 — Fix uninstall notification (errors no longer swallowed)

## Fixed

### Uninstall dashboard signal now shows actual result
The uninstall notification was printing "✓ dashboard notified" even when the HTTP request failed (network error, DNS failure, timeout). Errors are now surfaced: on failure, shows "⚠ could not reach dashboard — machine will appear offline, not uninstalled". On success, shows "✓ dashboard notified" as before.

---

# Sandwalk v1.3.42 — Install/uninstall status tracking

## Added

### Machine install/uninstall lifecycle tracking
`sandwalk uninstall` now sends a signal to the API Gateway (before stopping the daemon) that marks the machine as `status='uninstalled'` in the DB. Every daemon startup resets it to `status='active'` via the existing `register()` call. The dashboard shows **UNINSTALLED** (red) or **OFFLINE** (grey, last_seen > 24h) badges next to each machine's hostname — making it easy to distinguish machines that lost connectivity from ones that had the agent deliberately removed.

---

# Sandwalk v1.3.41 — Clean up duplicate local db entries from hash format change

## Fixed

### Local db purges old sha256:-prefixed hash rows on startup
v1.3.40 changed `HashValue()` from `sha256:<64-hex>` (71 chars, truncated by MySQL) to plain `<64-hex>` (64 chars). Existing local db rows had the old format. New scans insert new rows with the new format — since the `ON CONFLICT` key is `value_hash`, old and new rows coexist as duplicates. On startup, the daemon now deletes all rows where `value_hash LIKE 'sha256:%'` and logs the count. Subsequent full scan repopulates cleanly.

---

# Sandwalk v1.3.40 — Fix value_hash truncation (drop_hash never worked)

## Fixed

### Root cause of drop_hashes never closing findings in remote DB
`HashValue()` produced `sha256:<64-hex>` = 71 characters. The `value_hash` MySQL column was `VARCHAR(64)`. MySQL silently truncated every stored hash to 64 chars. Every subsequent `WHERE value_hash IN (71-char-hash)` matched zero rows — meaning **every drop_hash, mark-rotated, and mark-removed-active UPDATE has silently failed since the beginning**. The only things that ever worked were PATCH-by-id from the dashboard.

Fix: removed the `sha256:` prefix from `HashValue()` — the hash is now the raw 64 hex chars which fits exactly in `VARCHAR(64)`. The Lambda migration also expands the column to `VARCHAR(128)` and deletes the old truncated rows (the orphaned 64-char `sha256:`-prefixed rows that were stored wrong).

---

# Sandwalk v1.3.39 — Watcher now populates local db

## Fixed

### Real-time watcher findings written to local db
The FSEvents watcher uploaded findings to the remote DB (API Gateway) but never wrote them to the local db. Reconcile and `sandwalk findings` CLI would miss any secret first caught by the watcher. Now, after a confirmed successful upload (`client.Upload` returns nil), the watcher calls `localdb.UpsertFindings` and `localdb.MarkRotated` — the same writes the sweep path makes. Order is: API Gateway first, local db second.

---

# Sandwalk v1.3.38 — Unified removed_active via API Gateway

## Added / Fixed

### `removed_active_hashes` field in ScanPayload
A new field alongside `drop_hashes` carries the correct semantics for secrets that left a file: the file is gone (or the secret was removed) but the credential itself may still be live — the user should rotate it. Previously this was a separate HTTP call to the dashboard server (required VPN, broken off-VPN). Now everything goes through the same `POST /sandwalk/findings` → SQS → Lambda path.

### Reconcile uses `removed_active_hashes`
When a secret disappears from a file (detected by Reconcile comparing local db to current scan), it is now sent as `removed_active_hashes` instead of `drop_hashes`. `drop_hashes` = confirmed inactive by Kingfisher validation. `removed_active_hashes` = secret gone from file, liveness unknown.

### Revalidate marks deleted-file findings as `removed_active`
When a machine finding's file is missing (`os.Stat` fails), the agent sends `removed_active_hashes` using the `value_hash` returned by the revalidate endpoint — no local db dependency, works even if local db already shows it as rotated.

### Lambda handles `removed_active_hashes`
New `_handle_removed_active_hashes()` sets `status='removed_active', verified_active=1` for the matching rows (keeps the credential flagged as potentially live).

---

# Sandwalk v1.3.37 — Fix revalidate for deleted files

## Fixed

### Deleted files now correctly closed in the remote DB via revalidate
The revalidate endpoint now returns `{path, value_hash, source_type}` per finding instead of just file paths. When the agent detects a file is gone (`os.Stat` fails) and the finding is `source_type=machine`, it directly sends the `value_hash` as a drop_hash to the Lambda — no local db lookup needed. Previously, the agent called Reconcile which queries the local db for `status='open'`; if the local db already showed the finding as `rotated` (set by `handleDeleted`), Reconcile returned empty and nothing was sent, leaving the remote DB permanently stuck as `open`. Git findings (`source_type=git`) keep existing behavior since their paths don't exist on disk by design.

---

# Sandwalk v1.3.36 — Local db: exclude Spotlight and other blacklisted paths

## Fixed

### Local db no longer stores findings from excluded paths
`UpsertFindings` now checks each finding's file path against `manifest.IsExcluded`. Paths like `~/Library/Metadata/CoreSpotlight` that are in the walk blacklist are skipped — they can never be revisited by the sweep to generate a drop_hash, so they'd go permanently stale in the local db. A `purgeExcluded()` cleanup also runs at daemon startup to retroactively clean up any stale entries written before this fix.

---

# Sandwalk v1.3.35 — Fix ad-hoc builds to set correct code identifiers for PPPC

## Fixed

### Ad-hoc builds now set bundle identifiers so PPPC grants take effect
`build.sh` previously only set `com.sandwalk` and `com.sandwalk.kingfisher` identifiers when `SIGN_APP_IDENTITY` was set (real-cert builds). Ad-hoc builds left Go's default `Identifier=a.out` and kingfisher's auto-generated hash, causing the PPPC `CodeRequirement = identifier "com.sandwalk"` to never match. The PPPC TCC grants (Full Disk Access, Downloads, Desktop, Documents) were silently ineffective. Now `codesign -s - -i <id>` runs for ad-hoc builds too, setting the correct identifier without a certificate.

---

# Sandwalk v1.3.34 — Local findings db (no dashboard dependency for reconcile or CLI)

## Added

### Local findings db (`/var/db/sandwalk/db.sqlite`)
The daemon now maintains a `local_findings` table on every device. After each scan, active findings are written as `open` and inactive ones as `rotated`. This table is the on-device source of truth, independent of the dashboard.

### Reconcile no longer calls the dashboard
`Reconcile()` previously fetched open findings from the dashboard server over HTTP (required VPN, added latency on every watcher event). It now reads from the local db instead — zero network calls, works off-VPN, and is orders of magnitude faster.

### `sandwalk findings` works offline
The CLI command now reads from the local db instead of calling the dashboard. No VPN or network access required.

---

# Sandwalk v1.3.33 — Fix watcher reconcile performance

## Fixed

### Watcher no longer hammers dashboard on every file change
`Reconcile()` in the watcher was called for every FSEvents file change. Since reconcile makes an HTTP request to the dashboard to fetch open findings, high-frequency writers (MySQL Workbench autosave, Biome tmp, editors) were generating hundreds of dashboard queries per minute. Added a 5-minute per-path debounce: reconcile is called at most once per path per 5 minutes from the watcher. The daily sweep and revalidate still reconcile every open finding unconditionally.

---

# Sandwalk v1.3.32 — Fix uninstall -r leaving behind data

## Fixed

### `sandwalk uninstall -r` now fully cleans up
The full-removal path used `os.Remove("/var/db/sandwalk")` which silently fails if the directory is non-empty (e.g. `pending_uploads.jsonl` still present). Replaced with `os.RemoveAll` so `-r` guarantees a complete wipe.

---

# Sandwalk v1.3.31 — Scanner accuracy fixes

## Fixed

### CoreSpotlight false positives eliminated
User-level `/Users/*/Library/Metadata/CoreSpotlight` paths now excluded from all scans. Spotlight journal blobs are binary index caches — a secret found there traces to the original source file, not the index. The system path was already excluded; this adds the user path.

### Reconcile scoped to current machine
`OpenFindingsForFile` fetched all 500 findings across the whole fleet with no `machine_id` filter. On large fleets the target finding could be paged out, leaving removed secrets permanently `open`. Now filters by machine.

### Reconcile and lifecycle errors now logged
`MarkRemovedActive` errors were silently dropped. `OpenFindingsForFile` network failures were swallowed without a log line. Both now emit to `daemon.log`.

### Dashboard HTTP errors no longer silently succeed
`post()` never checked the HTTP status code — a 403/500 looked like success. Now returns an error for any non-2xx.

---

# Sandwalk v1.3.30 — Persistent upload queue (findings never dropped)

## Fixed
- Findings that fail to upload (DNS failure, TLS timeout, network flap) are now
  queued in `/var/db/sandwalk/pending_uploads.jsonl` and retried every 30s
  until the server returns 200. Previously a single failed upload silently
  dropped the finding forever. This was the root cause of:
    - GitHub PAT in Downloads not appearing in the dashboard
    - Revalidation results (rotated/active) not being recorded
    - Any watcher finding lost during a VPN/proxy DNS flap
  The queue persists across daemon restarts — findings from a previous run
  are re-uploaded on the next start.

---

# Sandwalk v1.3.29 — Upload retry on transient network errors

## Fixed
- `send()` in the uploader now retries up to 3 times with exponential backoff
  (5s, 20s) on network errors (DNS failure, TLS timeout, connection refused).
  Previously, a single DNS flap silently dropped the entire finding batch —
  findings found by the watcher or sweep never reached the server. This was the
  root cause of the GitHub PAT in Downloads not appearing in the dashboard and
  of revalidation results not being recorded.

---

# Sandwalk v1.3.28 — Targeted re-validation via API Gateway

## Added
- **Re-validate on device** now scans ONLY the specific files that have open
  findings, instead of triggering a full system sweep (934k files, 8+ min).
  Flow: dashboard → ECS (VPN) writes `scope=revalidate` rescan request →
  agent polls API Gateway (no VPN) → consumer Lambda queries DB for open
  finding file paths and bundles them in the response → agent scans each file:
    - Secret still there: Kingfisher validates live, result uploaded
    - File gone / secret removed: finding marked `removed_active`
  This also works off-VPN for all machines since it uses the existing
  `GET /sandwalk/rescan/pending` API Gateway route.

---

# Sandwalk v1.3.27 — Robust git root finder for commit blame

## Fixed
- `gitBlameForSecret` now uses `findGitRoot()` which walks UP the directory
  tree looking for a `.git` entry before falling back to `git rev-parse`.
  The previous approach relied solely on `git rev-parse --show-toplevel` which
  can fail when the daemon runs as root (different PATH/HOME environment). This
  fixes MISSING commit author on machines like alice-mbp01 where the repo is in a
  user home directory.

---

# Sandwalk v1.3.26 — Fix commit author overwrite + deleted repo reconcile

## Fixed

### Commit author overwritten by secondary repo clone (`scanner.go`)
When the same secret exists in multiple clones of a repo (e.g. `Acme/example-repo`
and `Acme-fork/example-repo`), each clone produces a separate finding with the
same `value_hash`. The last write won — if the secondary clone's pickaxe found
only a merge commit (no real author), it overwrote the correct author from the
first clone with an empty or `GitHub` value.
Fix: secondary dedup pass keyed on `(value_hash, pattern_id, source_type)`
that always prefers a real human author over an empty/bot author across clones.

### Deleted git repo findings never closed (`lifecycle.go`)
`OpenFindingsForFile` used exact path matching. When a deleted git repo root
(e.g. `/Users/alice/test/example-repo`) was passed, no finding matched because
findings store relative paths (`notebooks/example.ipynb`). Nothing got reconciled.
Fix: also match findings whose `file_path` is a prefix of the repo root,
so all findings under a deleted repo are correctly marked `removed_active`.

---

# Sandwalk v1.3.25 — Fix git blame accuracy + stale finding closure

## Fixed

### git blame: wrong author for files in subdirectories
`gitBlameForSecret` was passing the file's parent directory as `-C` to
`git log`, but `git log -S` requires a path **relative to the repo root**.
When the file lives in a subdirectory the git root is not the immediate parent,
so git couldn't resolve the path and returned nothing. Fix: run
`git rev-parse --show-toplevel` first, use that as `-C`, then compute a
relative path from root to file. Fixes MISSING author on files like
`tools/main.py`, `example.ipynb`, etc.

### git blame: `GitHub` merge-author never overwritten with real author
The consumer Lambda used `COALESCE(VALUES(commit_author), commit_author)`
which keeps the existing value even when the incoming value is better. If
`GitHub` was written first (merge-committer), a subsequent scan with the real
author (`example-dev`) would never replace it. Fix: use `IF()` logic that
prefers the incoming value unless it is NULL/empty or `GitHub` (merge bot).

### deleted git repos not detected on full scans
`store.Clear()` wiped the manifest before `Plan()` ran, leaving `prev`
empty so `deletedGitRepos` was always empty on full scans. Fix: run `Plan()`
once BEFORE `Clear()` to capture repos gone since last sweep, then clear and
re-plan for the actual scan.

### UI: hide INTRODUCED BY for `.git/config` findings
Files inside `.git/` (e.g. credential helper tokens in `.git/config`) are
never committed to git history — showing an empty INTRODUCED BY row is
confusing. Now suppressed for any file path containing `/.git/`.

---

# Sandwalk v1.3.24 — Hide uninstall -r from help

## Changed
- `sandwalk uninstall -r` (full removal) no longer appears in `sandwalk help`.
  The command still works for those who know about it; it is intentionally
  undiscoverable to prevent accidental full data wipe.

---

# Sandwalk v1.3.23 — Dashboard UI updates + sandwalk uninstall command

## Added
- `sandwalk uninstall` — stops the daemon, removes binaries, plist, CLI symlink
  and logs, but **keeps scan data** (`/var/db/sandwalk/`) so a reinstall resumes
  from the last scan state.
- `sandwalk uninstall -r` — removes absolutely everything including manifest,
  scan DB, and the entire install directory. Clean slate.

## Dashboard
- Login page: Shield icon replaced with Sandwalk logo.
- All Findings: ACTIVE + PASSPHRASE columns merged into a single **KEY STATUS**
  column (shows LIVE KEY / ROTATED and 🔓 NO PASS / 🔒 PROTECTED for SSH keys).
- All Findings: new **CREDENTIAL** filter dropdown — filter by specific secret
  type (Google API Key, GitHub PAT, AWS Secret Key, etc.) across all machines.
- Dashboard stat card: "IN GIT" → **GIT COMMITS**; source tab "GIT HISTORY" → **GIT COMMITS**.
- Dashboard header: removed duplicate live-pulse dot.

---

# Sandwalk v1.3.22 — Auto-close findings when git repo is deleted

## Fixed
- Git findings are now automatically moved to `removed_active` or `rotated`
  when the git repository they came from no longer exists on the machine.
  Previously, if a cloned repo was deleted, its findings stayed `open` forever
  because the deletion detection skipped `git:` manifest entries entirely.
- `store.Plan()` now returns `deletedGitRepos` — repo paths that were in the
  manifest but not seen in the latest walk. The daemon reconciles all findings
  whose file path is under that repo root, then removes the stale manifest entry.

---

# Sandwalk v1.3.21 — Fix git blame showing merge commit authors

## Fixed
- `gitBlameForSecret` now passes `--no-merges` to `git log -S`, skipping GitHub
  merge commits that were incorrectly shown as the secret author. The real
  committer (who wrote the code) is now shown instead of "GitHub".
- Same fix applied to the `git log -1` fallback.

---

# Sandwalk v1.3.20 — Git blame: pickaxe author detection

## Fixed
- `gitBlameForSecret` now uses `git log -S <snippet>` (pickaxe) to find who **introduced** the secret, not just who last touched the file. Merge committers no longer appear as the author.
- Fallback to `git log -1` when the snippet is empty or pickaxe returns nothing.

---

# Sandwalk v1.3.19 — Git author fallback for on-disk files

## Added
- `gitBlameForSecret()` fallback in `kingfisher.go`: when a git-source finding's file still exists on disk, Kingfisher returns no `git_metadata`. The agent now runs `git log` on the file to populate `commit_author`, `commit_hash`, and `commit_date`.

---

# Sandwalk v1.3.18 — Rescan via API Gateway (no VPN required)

## Changed
- Agent rescan polling (`/sandwalk/rescan/pending`) and fulfill (`/sandwalk/rescan/{id}/fulfill`) now go through the public API Gateway instead of the VPN-gated dashboard URL. Rescans work for all machines regardless of VPN.

## Added
- Consumer Lambda extended to handle HTTP events for rescan routes in addition to SQS findings.
- Two new API Gateway routes: `GET /sandwalk/rescan/pending`, `POST /sandwalk/rescan/{id}/fulfill`.

---

# Sandwalk v1.3.17 — `sandwalk findings` scoped to local machine

## Fixed
- `sandwalk findings` CLI command now filters by the local machine's ID. Previously returned findings for all machines in the fleet.

---

# Sandwalk v1.3.16 — Split rescan button + incremental/full scan modes

## Added
- Rescan button is now a split button with a dropdown: **Incremental** (changed files only, fast) and **Full Scan** (wipes manifest, all files + git history).
- `forceGit` flag in `store.Plan()`: baseline, daily, and full sweeps always re-scan all git repos for commit metadata; standard (incremental) skips unchanged repos.

## Fixed
- Rescan default scope changed from `standard` to `full` in the dashboard.

---

# Sandwalk v1.3.15 — Force git re-scan on daily/baseline sweeps

## Fixed
- Daily sweep now always re-scans git repositories (`forceGit=true`) so commit metadata is populated even when no new commits were made.

---

# Sandwalk v1.3.14 — Policy + update check at 5 min interval

## Changed
- Policy fetch interval: 30 min → **5 min** (`policyEvery=30` ticks × 10s).
- Update check interval: every 10s → **5 min** (`updateEvery=30` ticks × 10s).

---

# Sandwalk v1.3.13 — Findings endpoint renamed to `/sandwalk/findings`

## Changed
- Agent uploads findings to `/sandwalk/findings` (was `/api/scans`). API Gateway route `/api/scans` deleted.
- Server router prefix updated to match.

---

# Sandwalk v1.3.12 — Fix git commit metadata JSON struct

## Fixed
- `GitMetadata` struct in `kingfisher.go` was flat (`commit_hash`, `commit_date` directly under `git_metadata`) but Kingfisher nests them under a `commit` object (`git_metadata.commit.id`, `git_metadata.commit.committer.name`). Struct corrected; commit author now properly extracted.

---

# Sandwalk v1.3.11 — `--commit-metadata` for git scans + full rescan default

## Added
- `CommitMetadata: true` passed to Kingfisher for all git history scans so commit author/hash/date are captured.
- Rescan default scope changed from `standard` to `full` in dashboard API client.

## Fixed
- Consumer Lambda `ON DUPLICATE KEY UPDATE` now includes `commit_hash`, `commit_author`, `commit_date` via `COALESCE` so re-scans of existing git findings populate the fields.

---

# Sandwalk v1.3.10 — Kingfisher supply-chain pin + FDA self-check accuracy

## Security
- `build.sh` pins bundled Kingfisher by version + SHA-256. A drifted or tampered upstream now fails the build closed.
- Records `/opt/sandwalk/KINGFISHER_VERSION` for fleet auditability.

## Fixed
- `fdaGranted()` now checks the installed configuration-profile list (`system_profiler`) instead of the cached daemon TCC probe. A removed PPPC profile reports **denied** even while the daemon holds cached access.

---

# Sandwalk v1.2.0 — Kingfisher rewrite

A ground-up rewrite of the endpoint agent in **Go (single compiled binary)** with
**MongoDB Kingfisher** as the detection + validation engine, replacing the Python
agent + ripgrep + custom verifier.

## Why

The v1.1.x Python+ripgrep agent kept hanging on FIFOs/sockets/special files,
took 20+ minutes per full `/` scan, and re-scanned everything from scratch every
time. Kingfisher gates on `is_file()` before opening (FIFOs can never block it),
is Rust+Hyperscan fast, and validates inline.

## What changed

### Agent — now a single Go binary (`/opt/sandwalk/bin/sandwalk`)
- **Engine**: Kingfisher replaces ripgrep + `verifier.py`. Detection and live
  validation happen in one pass. Scoped to our supply-chain detectors via
  `--rule`.
- **No more FIFO hang**: the Go walker `lstat`s and only ever hands regular files
  to Kingfisher; Kingfisher itself also gates on `is_file()`. The whole class of
  blocking bugs (and the 20-min watchdog) is gone.
- **Incremental scanning**: a SQLite manifest (`/var/db/sandwalk/manifest.sqlite`)
  tracks `path, size, ctime, inode`. The daily sweep only re-scans files whose
  `ctime`/`inode`/`size` changed. First sweep is a full baseline; thereafter only
  deltas. Ruleset changes invalidate the manifest and force a re-scan.
- **Real-time watcher**: macOS FSEvents → scan changed file → upload immediately.
- **Bundled binary**: `/opt/sandwalk/bin/kingfisher` ships in the `.pkg` (16 MB
  total, down from 143 MB).

### Finding lifecycle
- **Removed-but-active tag**: when a secret leaves a file, the agent re-validates
  the old value. If it's **rotated** → marked fixed. If it's **still live** (moved
  elsewhere) → new dashboard status **`removed_active`**.
- **Daily re-validation**: rotation is detected on a time cadence (not gated on
  file change), plus on demand via "Validate All".

### Dashboard + server
- **Validate All** button per machine → re-validates every active secret and pops
  up a summary (still-active vs rotated vs unknown).
- **Verification endpoints** now shell out to `kingfisher validate` (bundled in
  the ECS image) — same engine everywhere.
- **Multi-file locations** retained (a secret in several files shows all paths).
- New `removed_active` badge (purple) in the UI.

### Policy
Unchanged fetch/apply loop from API Gateway. Policy fields now map onto Kingfisher
flags: `patterns.enabled` → `--rule` allowlist, `exclude_paths` → walk skips,
`verify_credentials` → validation on/off, `ssh_require_no_passphrase` → drop
encrypted keys.

## Behavior changes to note
- **Standalone AWS AKIA key IDs are no longer reported on their own.** Kingfisher
  treats a key ID without its secret as non-exploitable and only surfaces the AWS
  **secret key** (auto-pairing the nearby key ID for STS validation). This is a
  deliberate precision improvement — a key ID alone can't be validated or used.
- **SSH/TLS keys**: passphrase-less keys are flagged (the dangerous case);
  encrypted keys are dropped when policy requires no-passphrase. Passphrase status
  is inferred from which Kingfisher rule fired.

## Distribution
Built via `bash build.sh 1.2.0` → `releases/Sandwalk-1.2.0.pkg`. **Not uploaded
to S3** — this is a standalone build for evaluation / PPPC (MDM) rollout.
