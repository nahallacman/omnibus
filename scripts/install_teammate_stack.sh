#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Turnkey Teammate Stack Installer for Omnibus + Herdr + reviewr
#
# Installs and configures everything a teammate needs to run the full stack
# without copying any personal data or hardcoding user-specific paths.
# After running this installer, run `omnibus onboard wizard` (or `omnibus reinit --onboarding`,
# to walk through guided first-run onboarding
# (Company / Group .ai / Personal .ai tier discovery & binding).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OMNIBUS_REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

DEV_DIR="${OMNIBUS_DEV_ROOT:-${HOME}/dev}"
BIN_DIR="${HOME}/.local/bin"
OMNIBUS_HOME_DIR="${OMNIBUS_HOME:-${HOME}/.omnibus}"
HERDR_CONFIG_DIR="${HOME}/.config/herdr"
GITLAB_HOST="${OMNIBUS_GITLAB_HOST:-gitlab.example.com}"
MESHWORKS_REPO_URL="${OMNIBUS_MESHWORKS_REPO_URL:-https://${GITLAB_HOST}/org/meshworks.git}"


DRY_RUN=false
NON_INTERACTIVE=false
ASSUME_YES=false
CONTAINER_MODE=false
REPAIR_MODE=false
SKIP_HERDR=false
SKIP_REVIEWR=false
NO_CLONE=false
INSTALL_SLACK_SERVICE=false
CONTAINER_ENGINE="${OMNIBUS_CONTAINER_ENGINE:-}"

print_usage() {
    cat <<EOF
install_teammate_stack.sh — Turnkey Teammate Stack Installer (Omnibus + Herdr + reviewr)

Usage: $(basename "$0") [OPTIONS]

Options:
  --dry-run                  Preview every install/config action without modifying disk
  --yes, -y                  Explicitly grant permission to inspect local tools and write target paths
  --non-interactive          Run without interactive prompts (requires --yes unless --dry-run)
  --container                Build & launch isolated teammate sandbox container (zero host OS mutation)
  --repair                   Idempotently converge/repair install and emit AI repair prompt if issues remain
  --dev-dir <dir>            Developer workspace root (default: ${DEV_DIR})
  --bin-dir <dir>            Target CLI symlink directory (default: ${BIN_DIR})
  --omnibus-home <dir>         Isolated Omnibus state home (default: ${OMNIBUS_HOME_DIR})
  --herdr-config-dir <dir>   Herdr config directory (default: ${HERDR_CONFIG_DIR})
  --gitlab-host <host>       GitLab hostname for reviewr & onboarding (default: ${GITLAB_HOST})
  --skip-herdr               Skip installing/checking herdr binary
  --skip-reviewr             Skip installing/configuring persiyanov/herdr-reviewr plugin
  --no-clone                 Skip cloning companion repos (meshworks)
  --install-slack-service    Opt-in: install omnibus-slack-watcher systemd --user service
  -h, --help                 Show this help message

Next Step After Install:
  Run \`omnibus onboard wizard\` (or \`omnibus reinit --onboarding\`) to walk through interactive setup
  for your Group .ai (must be an existing group repo) and Personal .ai repositories.
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --yes|-y)
            ASSUME_YES=true
            shift
            ;;
        --non-interactive)
            NON_INTERACTIVE=true
            shift
            ;;
        --container)
            CONTAINER_MODE=true
            shift
            ;;
        --repair)
            REPAIR_MODE=true
            shift
            ;;
        --dev-dir)
            DEV_DIR="${2:-}"
            shift 2
            ;;
        --dev-dir=*)
            DEV_DIR="${1#--dev-dir=}"
            shift
            ;;
        --bin-dir)
            BIN_DIR="${2:-}"
            shift 2
            ;;
        --bin-dir=*)
            BIN_DIR="${1#--bin-dir=}"
            shift
            ;;
        --omnibus-home)
            OMNIBUS_HOME_DIR="${2:-}"
            shift 2
            ;;
        --omnibus-home=*)
            OMNIBUS_HOME_DIR="${1#--omnibus-home=}"
            shift
            ;;
        --herdr-config-dir)
            HERDR_CONFIG_DIR="${2:-}"
            shift 2
            ;;
        --herdr-config-dir=*)
            HERDR_CONFIG_DIR="${1#--herdr-config-dir=}"
            shift
            ;;
        --gitlab-host)
            GITLAB_HOST="${2:-}"
            MESHWORKS_REPO_URL="https://${GITLAB_HOST}/org/meshworks.git"
            shift 2
            ;;
        --gitlab-host=*)
            GITLAB_HOST="${1#--gitlab-host=}"
            MESHWORKS_REPO_URL="https://${GITLAB_HOST}/org/meshworks.git"
            shift
            ;;
        --skip-herdr)
            SKIP_HERDR=true
            shift
            ;;
        --skip-reviewr)
            SKIP_REVIEWR=true
            shift
            ;;
        --no-clone)
            NO_CLONE=true
            shift
            ;;
        --install-slack-service)
            INSTALL_SLACK_SERVICE=true
            shift
            ;;
        -h|--help)
            print_usage
            exit 0
            ;;
        *)
            echo "Error: Unknown option '$1'." >&2
            print_usage >&2
            exit 2
            ;;
    esac
done

run_or_preview() {
    if [ "$DRY_RUN" = true ]; then
        echo "[dry-run] $*"
        return 0
    fi
    "$@"
}

# Include standard local/brew directories in lookup PATH without clobbering caller overrides
LOOKUP_PATH="${PATH}:${BIN_DIR}:${HOME}/.local/bin:/home/linuxbrew/.linuxbrew/bin"

find_tool() {
    PATH="$LOOKUP_PATH" command -v "$1" 2>/dev/null || true
}

echo "🧠 ─── Omnibus Teammate Stack Installer ────────────────────────"
echo "   Omnibus Repo:   ${OMNIBUS_REPO_ROOT}"
echo "   Dev Root:     ${DEV_DIR}"
echo "   CLI Bin Dir:  ${BIN_DIR}"
echo "   Omnibus Home:   ${OMNIBUS_HOME_DIR}"
echo "   GitLab Host:  ${GITLAB_HOST}"
echo "   Mode:         $([ "$CONTAINER_MODE" = true ] && echo container || ([ "$REPAIR_MODE" = true ] && echo repair || echo host))"
echo "   Dry Run:      ${DRY_RUN}"
echo "──────────────────────────────────────────────────────────────────────"

# Explicit permissions consent gate before scanning local machine, container build/run, or modifying target paths
if [ "$DRY_RUN" = false ] && [ "$ASSUME_YES" = false ]; then
    echo ""
    echo "🔐 Permission Required Before Local Machine Inspection / Install:"
    if [ "$CONTAINER_MODE" = true ]; then
        echo "   This script will inspect docker/podman availability, build 'omnibus-teammate:local',"
        echo "   and launch an isolated container with named volume 'brain-teammate-home'."
    else
        echo "   This script will inspect tool availability on PATH and write ONLY to:"
        echo "     • CLI symlink:    ${BIN_DIR}/brain"
        echo "     • Omnibus state:    ${OMNIBUS_HOME_DIR}/config.json (isolated; never copies personal data)"
        echo "     • Herdr config:   ${HERDR_CONFIG_DIR}/ (if reviewr enabled; preserves existing files)"
        echo "     • Workspace dir:  ${DEV_DIR}/meshworks (unless --no-clone)"
    fi
    echo "   No secrets are read or transmitted."
    # Fail closed in non-interactive or non-TTY sessions unless --yes or --dry-run was supplied.
    if [ "$NON_INTERACTIVE" = true ] || [ ! -t 0 ]; then
        echo "🛑 Aborted: explicit consent required. Re-run interactively or pass --yes (or --dry-run to preview)." >&2
        exit 2
    fi
    printf "   May this installer inspect local tools and proceed with the actions above? [y/N]: "
    read -r CONSENT_ANS
    case "${CONSENT_ANS}" in
        y|Y|yes|YES) ;;
        *)
            echo "🛑 Cancelled by user (zero changes made)."
            exit 0
            ;;
    esac
fi

# Isolated container deployment mode (zero host OS mutation)
if [ "$CONTAINER_MODE" = true ]; then
    DOCKERFILE_PATH="${OMNIBUS_REPO_ROOT}/containers/teammate-stack/Dockerfile"
    if [ -z "$CONTAINER_ENGINE" ]; then
        CONTAINER_ENGINE="$(find_tool docker || find_tool podman || true)"
    fi
    if [ -z "$CONTAINER_ENGINE" ] && [ "$DRY_RUN" = false ]; then
        echo "❌ Neither docker nor podman found. Install Docker/Podman or use a separate WSL2 distro (wsl --install -d Ubuntu-24.04 --name brain-dev)." >&2
        exit 1
    fi
    EFF_ENGINE="${CONTAINER_ENGINE:-docker}"
    IMAGE_TAG="omnibus-teammate:local"
    echo ""
    echo "📦 Isolated Teammate Container Plan (zero changes to your host WSL/OS):"
    echo "   Dockerfile: ${DOCKERFILE_PATH}"
    echo "   Image:      ${IMAGE_TAG}"
    echo "   Volume:     brain-teammate-home -> /home/dev/.omnibus"
    run_or_preview "$EFF_ENGINE" build -f "$DOCKERFILE_PATH" -t "$IMAGE_TAG" "$OMNIBUS_REPO_ROOT"
    run_or_preview "$EFF_ENGINE" run --rm -it \
        --name brain-teammate \
        -v "brain-teammate-home:/home/dev/.omnibus" \
        "$IMAGE_TAG"
    exit 0
fi

# 1. Prerequisite Audit
echo ""
echo "1) Checking core prerequisites..."
MISSING_REQUIRED=()
for tool in git python3; do
    tpath="$(find_tool "$tool")"
    if [ -n "$tpath" ]; then
        echo "   ✅ ${tool}: ${tpath}"
    else
        echo "   ❌ ${tool}: MISSING (required)"
        MISSING_REQUIRED+=("$tool")
    fi
done

if [ "${#MISSING_REQUIRED[@]}" -gt 0 ] && [ "$DRY_RUN" = false ]; then
    echo "❌ Missing required tool(s): ${MISSING_REQUIRED[*]}. Install them and re-run." >&2
    exit 1
fi

for opt_tool in glab gcloud gpg agy omp brew; do
    tpath="$(find_tool "$opt_tool")"
    if [ -n "$tpath" ]; then
        echo "   ✅ ${opt_tool}: ${tpath}"
    else
        echo "   ℹ️  ${opt_tool}: not found (optional or install before auth)"
    fi
done

# 2. Ensure Omnibus CLI scripts are executable and symlinked into BIN_DIR
echo ""
echo "2) Linking Omnibus CLI commands into ${BIN_DIR}..."
run_or_preview mkdir -p "${BIN_DIR}"
for target_rel in "brain"; do
    src="${OMNIBUS_REPO_ROOT}/${target_rel}"
    link_name="$(basename "${target_rel}")"
    if [ -f "${src}" ]; then
        run_or_preview chmod +x "${src}"
        run_or_preview ln -sfn "${src}" "${BIN_DIR}/${link_name}"
        echo "   🔗 ${BIN_DIR}/${link_name} -> ${src}"
    fi
done

case ":${PATH}:" in
    *":${BIN_DIR}:"*)
        echo "   ✅ ${BIN_DIR} is already on PATH."
        ;;
    *)
        echo "   💡 Add to your shell profile (~/.bashrc or ~/.zshrc):"
        echo "      export PATH=\"${BIN_DIR}:\$PATH\""
        ;;
esac

# 3. Companion repository (meshworks)
echo ""
echo "3) Checking companion repositories in ${DEV_DIR}..."
if [ "$NO_CLONE" = true ]; then
    echo "   ℹ️  Skipped companion repo clone (--no-clone)."
else
    run_or_preview mkdir -p "${DEV_DIR}"
    MESHWORKS_DIR="${DEV_DIR}/meshworks"
    if [ -d "${MESHWORKS_DIR}/.git" ]; then
        echo "   ✅ meshworks already present at ${MESHWORKS_DIR}"
    elif [ "$DRY_RUN" = true ]; then
        echo "   [dry-run] git clone ${MESHWORKS_REPO_URL} ${MESHWORKS_DIR}"
    else
        if GIT_TERMINAL_PROMPT=0 git clone "${MESHWORKS_REPO_URL}" "${MESHWORKS_DIR}" >/dev/null 2>&1; then
            echo "   ✅ Cloned meshworks into ${MESHWORKS_DIR}"
        else
            echo "   ⚠️  Could not clone ${MESHWORKS_REPO_URL} yet (authenticate with 'glab auth login --hostname ${GITLAB_HOST}' and clone later if needed)."
        fi
    fi
fi

# 4. Herdr + persiyanov/herdr-reviewr Plugin
echo ""
echo "4) Setting up Herdr & persiyanov/herdr-reviewr plugin..."
HERDR_BIN="$(find_tool herdr)"
if [ "$SKIP_HERDR" = true ]; then
    echo "   ℹ️  Skipped Herdr check (--skip-herdr)."
elif [ -z "$HERDR_BIN" ]; then
    BREW_BIN="$(find_tool brew)"
    if [ -n "$BREW_BIN" ]; then
        echo "   📦 Installing herdr via Homebrew (${BREW_BIN})..."
        run_or_preview "$BREW_BIN" install herdr || echo "   ⚠️  brew install herdr failed; see https://herdr.dev"
        HERDR_BIN="$(find_tool herdr)"
    else
        echo "   ⚠️  herdr not found and brew unavailable. Install from https://herdr.dev then re-run."
    fi
else
    echo "   ✅ herdr found: ${HERDR_BIN}"
fi

if [ "$SKIP_REVIEWR" = true ]; then
    echo "   ℹ️  Skipped herdr-reviewr setup (--skip-reviewr)."
else
    REVIEWR_CFG_DIR="${HERDR_CONFIG_DIR}/plugins/config/persiyanov.reviewr"
    REVIEWR_CFG_FILE="${REVIEWR_CFG_DIR}/config.toml"
    HERDR_CFG_FILE="${HERDR_CONFIG_DIR}/config.toml"

    if [ -n "$HERDR_BIN" ]; then
        if "$HERDR_BIN" plugin list 2>/dev/null | grep -q "persiyanov.reviewr"; then
            echo "   ✅ persiyanov.reviewr plugin already installed."
        elif [ "$DRY_RUN" = true ]; then
            echo "   [dry-run] ${HERDR_BIN} plugin install persiyanov/herdr-reviewr"
        else
            echo "   📦 Installing persiyanov/herdr-reviewr plugin..."
            # Require explicit --yes or interactive TTY confirmation before installing third-party plugin.
            if [ "$ASSUME_YES" = true ]; then
                "$HERDR_BIN" plugin install persiyanov/herdr-reviewr || echo "   ⚠️  Could not install persiyanov/herdr-reviewr (check network)."
            elif [ "$NON_INTERACTIVE" = true ] || [ ! -t 0 ]; then
                echo "🛑 Aborted: installing persiyanov/herdr-reviewr in non-interactive mode requires --yes or --skip-reviewr." >&2
                exit 2
            else
                printf "   Install third-party plugin persiyanov/herdr-reviewr? [y/N]: "
                read -r REVIEWR_ANS
                case "${REVIEWR_ANS}" in
                    y|Y|yes|YES)
                        "$HERDR_BIN" plugin install persiyanov/herdr-reviewr || echo "   ⚠️  Could not install persiyanov/herdr-reviewr (check network)."
                        ;;
                    *)
                        echo "   ℹ️  Skipped persiyanov/herdr-reviewr plugin install."
                        ;;
                esac
            fi
        fi
    else
        echo "   ℹ️  herdr binary not yet installed; writing reviewr config files ahead of time."
    fi

    if [ "$DRY_RUN" = true ]; then
        echo "   [dry-run] Ensure ${REVIEWR_CFG_FILE} (default_scope = \"branch\", gitlab_host = \"${GITLAB_HOST}\")"
        echo "   [dry-run] Ensure prefix+f -> persiyanov.reviewr.toggle binding in ${HERDR_CFG_FILE}"
    else
        mkdir -p "${REVIEWR_CFG_DIR}" "${HERDR_CONFIG_DIR}"
        if [ ! -f "${REVIEWR_CFG_FILE}" ]; then
            cat > "${REVIEWR_CFG_FILE}" <<EOF
# Auto-open stays enabled for herdr worktree workspaces; toggle anytime with prefix+f
default_scope = "branch"
gitlab_host = "${GITLAB_HOST}"
EOF
            echo "   ✅ Wrote ${REVIEWR_CFG_FILE}"
        else
            echo "   ✅ Preserved existing ${REVIEWR_CFG_FILE}"
        fi

        if [ ! -f "${HERDR_CFG_FILE}" ] || ! grep -q "persiyanov.reviewr.toggle" "${HERDR_CFG_FILE}"; then
            cat >> "${HERDR_CFG_FILE}" <<'EOF'

[[keys.command]]
key = "prefix+f"
type = "plugin_action"
command = "persiyanov.reviewr.toggle"
EOF
            echo "   ✅ Added prefix+f toggle keybind to ${HERDR_CFG_FILE}"
        else
            echo "   ✅ prefix+f toggle keybind already present in ${HERDR_CFG_FILE}"
        fi

        if [ -n "$HERDR_BIN" ] && [ -S "${HERDR_CONFIG_DIR}/herdr.sock" ]; then
            "$HERDR_BIN" server reload-config >/dev/null 2>&1 || true
        fi
    fi
fi

# 5. Isolated per-user Omnibus Home & First-Run Bootstrap (NEVER copies personal data!)
echo ""
echo "5) Initializing isolated Omnibus Home (${OMNIBUS_HOME_DIR})..."
if [ "$DRY_RUN" = true ]; then
    echo "   [dry-run] Initialize ${OMNIBUS_HOME_DIR}/config.json via brain init"
else
    PYTHONPATH="${OMNIBUS_REPO_ROOT}/src" python3 -m omnibus_engine.cli init --home "${OMNIBUS_HOME_DIR}"
fi

# 6. Optional Slack Watcher systemd --user service (opt-in)
echo ""
if [ "$INSTALL_SLACK_SERVICE" = true ]; then
    echo "6) Installing opt-in omnibus-slack-watcher systemd --user service..."
    SLACK_INSTALLER="${OMNIBUS_REPO_ROOT}/scripts/install_slack_watcher_service.sh"
    if [ -x "$SLACK_INSTALLER" ]; then
        if [ "$DRY_RUN" = true ]; then
            "$SLACK_INSTALLER" --dry-run --brain-bin "${OMNIBUS_REPO_ROOT}/brain" --omnibus-home "${OMNIBUS_HOME_DIR}"
        else
            "$SLACK_INSTALLER" --install --brain-bin "${OMNIBUS_REPO_ROOT}/brain" --omnibus-home "${OMNIBUS_HOME_DIR}"
        fi
    fi
else
    echo "6) Slack watcher daemon: skipped (opt-in; pass --install-slack-service to enable)."
fi

# 7. Idempotent Verification & Status Summary
if [ "$REPAIR_MODE" = true ] && [ "$DRY_RUN" = false ]; then
    echo ""
    echo "7) Running v2 status verification..."
    PYTHONPATH="${OMNIBUS_REPO_ROOT}/src" python3 -m omnibus_engine.cli status || true
fi

echo ""
echo "🎉 ─── Teammate Stack Install Complete ───────────────────────────────"
echo "   Auth checklist (run if not already signed in):"
echo "     1. glab auth login --hostname ${GITLAB_HOST}"
echo "     2. gcloud auth application-default login && gcloud auth application-default set-quota-project example-vertex-project"
echo ""
echo "   Launch guided tier setup (Group .ai + Personal .ai):"
echo "     $ brain onboard wizard --gitlab-host ${GITLAB_HOST}"
echo "     $ brain reinit --onboarding"
echo "   (Idempotent self-heal anytime: brain onboard doctor --repair)"
echo "──────────────────────────────────────────────────────────────────────"
