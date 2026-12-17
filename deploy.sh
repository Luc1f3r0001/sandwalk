#!/usr/bin/env bash
#
# Sandwalk server + dashboard deploy. Two targets, one script.
#
#   ./deploy.sh local     Everything on this machine. SQLite, password login,
#                         no AWS, no Docker. Ctrl-C to stop.
#   ./deploy.sh prod      Build → ECR → terraform plan → (you confirm) → apply.
#                         Google SSO only. No password exists to configure.
#
# The two targets differ in one variable, APP_ENV, and the server refuses to
# start if it disagrees with ADMIN_PASSWORD in either direction — see
# server/auth.py. That is deliberate: a local convenience that can be switched
# on in production is not a local convenience, it is a backdoor with a flag.
#
# `build.sh` is a different thing entirely — it builds the agent .pkg that runs
# on fleet machines. This script does not touch it.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")" && pwd)"
cd "$REPO_ROOT"

AWS_REGION="${AWS_REGION:-us-east-1}"
AWS_PROFILE="${AWS_PROFILE:-sandwalk}"
ECR_REPO="sandwalk-dashboard"
ECS_CLUSTER="sandwalk"
ECS_SERVICE="sandwalk"
TF_DIR="$REPO_ROOT/terraform/infra"
# NOT auto-loaded: Terraform only picks up terraform.tfvars and *.auto.tfvars on
# its own. Without -var-file every run stops to prompt for each variable, which
# in a script reads as a hang. Gitignored, so it is a local file you must have.
TF_VARS="secrets.tfvars"

# Local runtime
LOCAL_PORT="${LOCAL_PORT:-8000}"
LOCAL_UI_PORT="${LOCAL_UI_PORT:-5173}"
LOCAL_DB="${LOCAL_DB:-$REPO_ROOT/.local/sandwalk.sqlite}"
LOCAL_ADMIN_EMAIL="${LOCAL_ADMIN_EMAIL:-local@sandwalk.test}"
LOCAL_ADMIN_USER="${ADMIN_USER:-admin}"
LOCAL_ADMIN_PASSWORD="${ADMIN_PASSWORD:-sandwalk}"

c_bold=$'\033[1m'; c_dim=$'\033[2m'; c_red=$'\033[31m'
c_grn=$'\033[32m'; c_ylw=$'\033[33m'; c_off=$'\033[0m'

say()  { echo "${c_bold}▸${c_off} $*"; }
warn() { echo "${c_ylw}!${c_off} $*"; }
die()  { echo "${c_red}✗${c_off} $*" >&2; exit 1; }
ok()   { echo "${c_grn}✓${c_off} $*"; }

need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required but not installed."; }

usage() {
    cat <<'USAGE'
sandwalk deploy

  ./deploy.sh local          Run the whole stack locally (SQLite + password login)
  ./deploy.sh local --build  Same, but serve the built bundle instead of Vite dev
  ./deploy.sh prod           Build, push to ECR, and apply Terraform (asks first)
  ./deploy.sh prod --plan    Plan only — build and push nothing, change nothing

Local environment (override by exporting before running):
  LOCAL_PORT        API port                     (default 8000)
  LOCAL_UI_PORT     Vite dev server port         (default 5173)
  LOCAL_DB          SQLite file                  (default .local/sandwalk.sqlite)
  ADMIN_USER        Local username               (default admin)
  ADMIN_PASSWORD    Local password               (default sandwalk)

Production:
  AWS_PROFILE       (default sandwalk)
  AWS_REGION        (default us-east-1)
USAGE
}

# ─── local ───────────────────────────────────────────────────────────────────
#
# No Docker. Docker buys reproducibility that a developer iterating on a Python
# file does not want to pay for — every edit would mean a rebuild. The prod
# image is built from the same source by the prod target, so the thing that
# actually ships is still containerised.
deploy_local() {
    local serve_built=0
    [[ "${1:-}" == "--build" ]] && serve_built=1

    need python3
    need npm

    say "Local stack — APP_ENV=local, SQLite, password login, no AWS"
    echo

    mkdir -p "$(dirname "$LOCAL_DB")" .local

    # 1. Python env
    if [[ ! -x .venv/bin/python3 ]]; then
        say "Creating .venv"
        python3 -m venv .venv
    fi
    say "Installing server dependencies"
    ./.venv/bin/pip install -q --disable-pip-version-check -r server/requirements.txt
    # boto3 is imported unconditionally by database.py even on the SQLite path.
    ./.venv/bin/pip install -q --disable-pip-version-check boto3 httpx pyyaml

    # 2. Env. SECRET_KEY is generated once and kept, so a restart does not
    #    invalidate the session cookie you are holding in the browser.
    if [[ ! -f .local/secret_key ]]; then
        ./.venv/bin/python3 -c "import secrets; print(secrets.token_urlsafe(48))" > .local/secret_key
    fi
    export APP_ENV=local
    export SECRET_KEY="$(cat .local/secret_key)"
    export DB_ENGINE=sqlite
    export DB_PATH="$LOCAL_DB"
    export ADMIN_USER="$LOCAL_ADMIN_USER"
    export ADMIN_PASSWORD="$LOCAL_ADMIN_PASSWORD"
    export LOCAL_ADMIN_EMAIL="$LOCAL_ADMIN_EMAIL"
    export AGENT_KEY="${AGENT_KEY:-local-agent-key}"
    export PYTHONPATH="$REPO_ROOT"
    # Deliberately NOT set: GOOGLE_CLIENT_ID/SECRET, DB_SECRET_ARN, AWS_*.
    # Local must not reach a real Google project or a real database.
    unset GOOGLE_CLIENT_ID GOOGLE_CLIENT_SECRET DB_SECRET_ARN || true

    # 3. Schema + seed the local admin so the SAME role lookup that runs in prod
    #    resolves locally too. Without this row the password authenticates but
    #    every admin-gated route answers 403, which reads as a broken build.
    say "Preparing $LOCAL_DB"
    ./.venv/bin/python3 - <<'PYSEED'
import os
from server.database import init_db, db, _now_iso
init_db()
email = os.environ["LOCAL_ADMIN_EMAIL"].strip().lower()
with db() as conn:
    # added_at is NOT NULL and has no default. Omitting it does not error here:
    # INSERT OR IGNORE swallows the constraint violation and inserts nothing, so
    # the seed would report success while leaving the role lookup to fail with a
    # 403 on every admin route. Pass all three columns.
    conn.execute(
        "INSERT OR IGNORE INTO admin_users(email, added_by, added_at) "
        "VALUES(?, 'deploy.sh local', ?)",
        (email, _now_iso()),
    )
    got = conn.execute("SELECT 1 FROM admin_users WHERE email=?", (email,)).fetchone()
if not got:
    raise SystemExit(f"FATAL: could not seed local admin {email}")
print(f"  local admin: {email}")
PYSEED

    # 4. Dashboard
    if [[ $serve_built -eq 1 ]]; then
        say "Building dashboard (VITE_LOCAL_AUTH=1)"
        (cd dashboard && npm install --silent && VITE_LOCAL_AUTH=1 npm run build)
        ok "Bundle in dashboard/dist — the server serves it at /"
    else
        (cd dashboard && npm install --silent)
    fi

    echo
    ok "Sign in with ${c_bold}${ADMIN_USER} / ${ADMIN_PASSWORD}${c_off}"
    if [[ $serve_built -eq 1 ]]; then
        echo "  Dashboard  http://127.0.0.1:${LOCAL_PORT}/"
    else
        echo "  Dashboard  http://127.0.0.1:${LOCAL_UI_PORT}/   ${c_dim}(Vite, proxies /api and /auth)${c_off}"
        echo "  API        http://127.0.0.1:${LOCAL_PORT}/"
    fi
    echo "  Database   $LOCAL_DB"
    echo "  ${c_dim}Ctrl-C stops everything.${c_off}"
    echo

    # 127.0.0.1, never 0.0.0.0. A password-authenticated server must not be
    # reachable from the coffee-shop wifi the laptop is on.
    ./.venv/bin/python3 -m uvicorn server.main:app \
        --host 127.0.0.1 --port "$LOCAL_PORT" --reload &
    local api_pid=$!
    # Kill the whole process group: uvicorn --reload spawns a child that
    # outlives a plain `kill $api_pid` and keeps the port bound.
    trap 'kill 0 2>/dev/null || true' EXIT INT TERM

    if [[ $serve_built -eq 0 ]]; then
        (cd dashboard && VITE_LOCAL_AUTH=1 npm run dev -- --port "$LOCAL_UI_PORT")
    else
        wait "$api_pid"
    fi
}

# ─── prod ────────────────────────────────────────────────────────────────────
deploy_prod() {
    local plan_only=0
    [[ "${1:-}" == "--plan" ]] && plan_only=1

    need docker; need aws; need terraform; need npm

    export AWS_PROFILE AWS_REGION
    say "Production — APP_ENV=prod, Google SSO only, AWS resources"
    echo "  profile $AWS_PROFILE   region $AWS_REGION"
    echo

    aws sts get-caller-identity >/dev/null 2>&1 \
        || die "AWS credentials are not valid. Run: aws sso login --profile $AWS_PROFILE"
    local account_id
    account_id="$(aws sts get-caller-identity --query Account --output text)"
    local registry="${account_id}.dkr.ecr.${AWS_REGION}.amazonaws.com"
    local tag="build-$(date -u +%Y%m%d%H%M)"

    [[ -f "$TF_DIR/$TF_VARS" ]] \
        || die "$TF_DIR/$TF_VARS is missing. It holds the deploy variables and is gitignored."

    if [[ $plan_only -eq 1 ]]; then
        say "Plan only — building and pushing nothing"
        (cd "$TF_DIR" && terraform init -input=false >/dev/null \
            && terraform plan -input=false -var-file="$TF_VARS")
        return
    fi

    # A dirty tree means the image will not match any commit, so the deployed
    # artefact cannot be traced back to source. Warn, do not block — a hotfix is
    # a legitimate reason to override.
    if [[ -n "$(git status --porcelain)" ]]; then
        warn "Working tree is dirty — this image will not match any commit."
        read -r -p "  Continue? [y/N] " reply
        [[ "$reply" == "y" || "$reply" == "Y" ]] || die "Stopped."
    fi

    # 1. Dashboard WITHOUT VITE_LOCAL_AUTH. The password login form is compiled
    #    out of this bundle; see dashboard/src/pages/LoginPage.tsx.
    say "Building dashboard (Google SSO only)"
    (cd dashboard && npm install --silent && npm run build)
    if grep -qF "Sign in locally" dashboard/dist/assets/*.js 2>/dev/null; then
        die "Production bundle contains the local sign-in form. Refusing to push."
    fi
    ok "Local sign-in form absent from the bundle"

    # 2. Image. linux/amd64 explicitly — Fargate does not run arm64 here, and a
    #    Mac builds arm64 by default, which fails only at task start.
    say "Building image ${ECR_REPO}:${tag} (linux/amd64)"
    docker build --platform linux/amd64 -t "${ECR_REPO}:${tag}" .

    say "Pushing to ECR"
    aws ecr get-login-password --region "$AWS_REGION" \
        | docker login --username AWS --password-stdin "$registry" >/dev/null
    docker tag "${ECR_REPO}:${tag}" "${registry}/${ECR_REPO}:${tag}"
    docker push --quiet "${registry}/${ECR_REPO}:${tag}"
    ok "Pushed ${registry}/${ECR_REPO}:${tag}"

    # 3. Terraform. The image tag is a variable, so the task definition revision
    #    is produced by Terraform — never by `aws ecs update-service`.
    echo
    say "Terraform plan"
    cd "$TF_DIR"
    terraform init -input=false >/dev/null
    terraform plan -input=false -var-file="$TF_VARS" \
        -var="dashboard_image_tag=${tag}" -out=.tfplan

    echo
    warn "Review the plan above. This changes live infrastructure."
    read -r -p "  Apply? [y/N] " reply
    if [[ "$reply" != "y" && "$reply" != "Y" ]]; then
        rm -f .tfplan
        die "Stopped. Nothing applied."
    fi

    terraform apply .tfplan
    rm -f .tfplan
    cd "$REPO_ROOT"

    # 4. Confirm it actually rolled out, rather than reporting success at the
    #    moment the API accepted the change.
    say "Waiting for the service to reach a steady state"
    aws ecs wait services-stable --cluster "$ECS_CLUSTER" --services "$ECS_SERVICE" \
        && ok "Service stable" \
        || die "Service did not stabilise. Check: aws ecs describe-services --cluster $ECS_CLUSTER --services $ECS_SERVICE"

    aws ecs describe-services --cluster "$ECS_CLUSTER" --services "$ECS_SERVICE" \
        --query 'services[0].{taskDefinition:taskDefinition,running:runningCount,desired:desiredCount}' \
        --output table
    ok "Deployed ${tag}"
}

case "${1:-}" in
    local) shift; deploy_local "$@" ;;
    prod)  shift; deploy_prod  "$@" ;;
    -h|--help|help|"") usage ;;
    *) die "Unknown target '${1}'. Try: ./deploy.sh --help" ;;
esac
