#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Idempotent installer, status reporter, and uninstaller for the Omnibus
# pure-harness `omnibus slack watch` background daemon (systemd --user + WSL2 fallback).

set -euo pipefail

SERVICE_NAME="omnibus-slack-watcher.service"
SCRIPT_PATH="$(readlink -f "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATE_UNIT="${REPO_ROOT}/config/systemd/${SERVICE_NAME}"

ACTION=""
DRY_RUN=false
NO_SYSTEMD=false
UNIT_DIR="${UNIT_DIR:-}"
OMNIBUS_BIN_ARG=""
OMNIBUS_HOME_ARG=""
CONFIG_DIR_ARG=""
PID_FILE_ARG=""
SYSTEMCTL_BIN_OVERRIDE="${SYSTEMCTL_BIN:-}"

print_usage() {
    cat <<'EOF'
Omnibus Slack Watcher Daemon Installer (systemd --user + WSL2 Fallback)

Usage:
  scripts/install_slack_watcher_service.sh [ACTION] [OPTIONS]

Actions:
  --install             Install rendered systemd --user unit, create ~/.config/omnibus
                        (mode 0700) + slack-watcher.env.example (never overwriting
                        existing slack-watcher.env), and enable/start via systemctl --user
                        (or print WSL2 background launch command when systemd is inactive)
  --uninstall           Stop/disable service if active and remove unit file cleanly
  --status              Report unit presence, systemctl --user or PID file state, and
                        whether SLACK_WEBHOOK_URL is configured (never prints the URL)
  --dry-run             Render exact unit file and print planned actions without touching
                        disk or invoking systemctl

Options:
  --unit-dir <dir>      Override systemd user unit directory
                        (default: ${UNIT_DIR:-$HOME/.config/systemd/user})
  --omnibus-bin <path>  Override path to the `omnibus` CLI executable in rendered unit (--brain-bin alias accepted)
  --omnibus-home <dir>  Override OMNIBUS_HOME / WorkingDirectory in rendered unit
  --config-dir <dir>    Override config directory (default: $HOME/.config/omnibus)
  --pid-file <path>     Override non-systemd fallback PID file path
  --no-systemd          Force non-systemd / WSL2 fallback mode without calling systemctl
  -h, --help            Show this help message and exit
EOF
}

set_action() {
    local requested="$1"
    if [ -n "${ACTION}" ] && [ "${ACTION}" != "${requested}" ]; then
        echo "Error: Conflicting actions '${ACTION}' and '${requested}'." >&2
        exit 2
    fi
    ACTION="${requested}"
}

require_arg() {
    local flag="$1"
    local val="${2:-}"
    if [ -z "${val}" ]; then
        echo "Error: ${flag} requires a non-empty argument." >&2
        exit 2
    fi
}

while [ $# -gt 0 ]; do
    case "$1" in
        --install|install)
            set_action "install"
            shift
            ;;
        --uninstall|uninstall)
            set_action "uninstall"
            shift
            ;;
        --status|status)
            set_action "status"
            shift
            ;;
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --no-systemd|--no-systemctl)
            NO_SYSTEMD=true
            shift
            ;;
        --unit-dir)
            require_arg "$1" "${2:-}"
            UNIT_DIR="$2"
            shift 2
            ;;
        --unit-dir=*)
            UNIT_DIR="${1#--unit-dir=}"
            require_arg "--unit-dir" "${UNIT_DIR}"
            shift
            ;;
        --omnibus-bin|--brain-bin)
            require_arg "$1" "${2:-}"
            OMNIBUS_BIN_ARG="$2"
            shift 2
            ;;
        --omnibus-bin=*|--brain-bin=*)
            OMNIBUS_BIN_ARG="${1#*=}"
            require_arg "--omnibus-bin" "${OMNIBUS_BIN_ARG}"
            shift
            ;;
        --omnibus-home)
            require_arg "$1" "${2:-}"
            OMNIBUS_HOME_ARG="$2"
            shift 2
            ;;
        --omnibus-home=*)
            OMNIBUS_HOME_ARG="${1#--omnibus-home=}"
            require_arg "--omnibus-home" "${OMNIBUS_HOME_ARG}"
            shift
            ;;
        --config-dir)
            require_arg "$1" "${2:-}"
            CONFIG_DIR_ARG="$2"
            shift 2
            ;;
        --config-dir=*)
            CONFIG_DIR_ARG="${1#--config-dir=}"
            require_arg "--config-dir" "${CONFIG_DIR_ARG}"
            shift
            ;;
        --pid-file)
            require_arg "$1" "${2:-}"
            PID_FILE_ARG="$2"
            shift 2
            ;;
        --pid-file=*)
            PID_FILE_ARG="${1#--pid-file=}"
            require_arg "--pid-file" "${PID_FILE_ARG}"
            shift
            ;;
        -h|--help|help)
            print_usage
            exit 0
            ;;
        *)
            echo "Error: Unknown argument '$1'. Pass --help for usage." >&2
            exit 2
            ;;
    esac
done

if [ -z "${ACTION}" ]; then
    if [ "${DRY_RUN}" = true ]; then
        ACTION="install"
    else
        print_usage >&2
        exit 2
    fi
fi

if [ ! -f "${TEMPLATE_UNIT}" ]; then
    echo "Error: Unit template not found at ${TEMPLATE_UNIT}" >&2
    exit 1
fi

EFFECTIVE_UNIT_DIR="${UNIT_DIR:-${HOME}/.config/systemd/user}"
UNIT_PATH="${EFFECTIVE_UNIT_DIR}/${SERVICE_NAME}"
EFFECTIVE_CONFIG_DIR="${CONFIG_DIR_ARG:-${OMNIBUS_SLACK_CONFIG_DIR:-${HOME}/.config/omnibus}}"
ENV_FILE="${EFFECTIVE_CONFIG_DIR}/slack-watcher.env"
ENV_EXAMPLE_FILE="${EFFECTIVE_CONFIG_DIR}/slack-watcher.env.example"
PID_FILE="${PID_FILE_ARG:-${OMNIBUS_SLACK_PID_FILE:-${EFFECTIVE_CONFIG_DIR}/omnibus-slack-watcher.pid}}"
LOG_FILE="${OMNIBUS_SLACK_LOG_FILE:-${EFFECTIVE_CONFIG_DIR}/omnibus-slack-watcher.log}"

# Resolve paths for unit rendering vs shell fallback commands.
UNIT_OMNIBUS_HOME="%h/dev/omnibus"
SHELL_OMNIBUS_HOME="${HOME}/dev/omnibus"
if [ -n "${OMNIBUS_HOME_ARG}" ]; then
    UNIT_OMNIBUS_HOME="${OMNIBUS_HOME_ARG}"
    SHELL_OMNIBUS_HOME="${OMNIBUS_HOME_ARG}"
fi

UNIT_OMNIBUS_BIN="%h/dev/omnibus/omnibus"
SHELL_OMNIBUS_BIN="${SHELL_OMNIBUS_HOME}/omnibus"
if [ -n "${OMNIBUS_BIN_ARG}" ]; then
    UNIT_OMNIBUS_BIN="${OMNIBUS_BIN_ARG}"
    SHELL_OMNIBUS_BIN="${OMNIBUS_BIN_ARG}"
elif [ -n "${OMNIBUS_HOME_ARG}" ]; then
    UNIT_OMNIBUS_BIN="${OMNIBUS_HOME_ARG}/omnibus"
    SHELL_OMNIBUS_BIN="${OMNIBUS_HOME_ARG}/omnibus"
elif [ ! -x "${SHELL_OMNIBUS_BIN}" ] && [ -x "${REPO_ROOT}/omnibus" ]; then
    SHELL_OMNIBUS_BIN="${REPO_ROOT}/omnibus"
fi

UNIT_CONFIG_DIR="%h/.config/omnibus"
if [ -n "${CONFIG_DIR_ARG}" ] || [ -n "${OMNIBUS_SLACK_CONFIG_DIR:-}" ]; then
    UNIT_CONFIG_DIR="${EFFECTIVE_CONFIG_DIR}"
fi

render_unit() {
    shopt -u patsub_replacement 2>/dev/null || true
    local content
    content="$(<"${TEMPLATE_UNIT}")"
    if [ "${UNIT_OMNIBUS_BIN}" != "%h/dev/omnibus/omnibus" ]; then
        content="${content//%h\/dev\/omnibus\/omnibus/${UNIT_OMNIBUS_BIN}}"
    fi
    if [ "${UNIT_OMNIBUS_HOME}" != "%h/dev/omnibus" ]; then
        content="${content//%h\/dev\/omnibus/${UNIT_OMNIBUS_HOME}}"
    fi
    if [ "${UNIT_CONFIG_DIR}" != "%h/.config/omnibus" ]; then
        content="${content//%h\/.config\/omnibus/${UNIT_CONFIG_DIR}}"
    fi
    printf '%s\n' "${content}"
}

is_default_user_unit_dir() {
    local default_home_dir="${HOME}/.config/systemd/user"
    local xdg_dir="${XDG_CONFIG_HOME:-${HOME}/.config}/systemd/user"
    [ "${EFFECTIVE_UNIT_DIR}" = "${default_home_dir}" ] || [ "${EFFECTIVE_UNIT_DIR}" = "${xdg_dir}" ]
}

resolve_systemctl() {
    if [ "${NO_SYSTEMD}" = true ]; then
        return 1
    fi
    if [ -n "${SYSTEMCTL_BIN_OVERRIDE}" ]; then
        if [ -x "${SYSTEMCTL_BIN_OVERRIDE}" ]; then
            printf '%s\n' "${SYSTEMCTL_BIN_OVERRIDE}"
            return 0
        fi
        return 1
    fi
    local found=""
    found="$(command -v systemctl 2>/dev/null)" || return 1
    # Never mutate the host user's systemd session when targeting a custom --unit-dir
    # with the system systemctl binary (/usr/bin/systemctl or /bin/systemctl).
    if ! is_default_user_unit_dir; then
        case "${found}" in
            /bin/systemctl|/usr/bin/systemctl|/usr/local/bin/systemctl)
                return 1
                ;;
        esac
    fi
    printf '%s\n' "${found}"
}

systemd_user_active() {
    local sc_bin
    sc_bin="$(resolve_systemctl)" || return 1
    "${sc_bin}" --user show-environment >/dev/null 2>&1
}

wsl2_launch_cmd() {
    printf "nohup bash -c 'set -a; [ -f \"%s\" ] && . \"%s\"; set +a; export OMNIBUS_HOME=\"%s\"; exec \"%s\" slack watch --grace-sec 300 --followup-sec 3600 --interval 20' >> \"%s\" 2>&1 & echo \$! > \"%s\"" \
        "${ENV_FILE}" "${ENV_FILE}" "${SHELL_OMNIBUS_HOME}" "${SHELL_OMNIBUS_BIN}" "${LOG_FILE}" "${PID_FILE}"
}

webhook_configured_source() {
    # Check process environment first without echoing value.
    if [ -n "${SLACK_WEBHOOK_URL:-}" ]; then
        printf 'environment\n'
        return 0
    fi
    # Inspect optional env file safely without sourcing or printing any secret value.
    if [ -f "${ENV_FILE}" ] && [ -r "${ENV_FILE}" ]; then
        local line raw_val
        while IFS= read -r line || [ -n "${line}" ]; do
            # Strip leading whitespace.
            line="${line#"${line%%[![:space:]]*}"}"
            case "${line}" in
                ""|\#*)
                    continue
                    ;;
                export[[:space:]]*)
                    line="${line#export}"
                    line="${line#"${line%%[![:space:]]*}"}"
                    ;;
            esac
            case "${line}" in
                SLACK_WEBHOOK_URL=*)
                    raw_val="${line#SLACK_WEBHOOK_URL=}"
                    # Strip trailing whitespace and optional matching quotes.
                    raw_val="${raw_val%"${raw_val##*[![:space:]]}"}"
                    if [[ "${raw_val}" == \"*\" ]] && [ "${#raw_val}" -ge 2 ]; then
                        raw_val="${raw_val:1:${#raw_val}-2}"
                    elif [[ "${raw_val}" == \'*\' ]] && [ "${#raw_val}" -ge 2 ]; then
                        raw_val="${raw_val:1:${#raw_val}-2}"
                    fi
                    if [ -n "${raw_val}" ]; then
                        printf 'env_file\n'
                        return 0
                    fi
                    ;;
            esac
        done < "${ENV_FILE}"
    fi
    return 1
}

read_pid_status() {
    if [ ! -f "${PID_FILE}" ]; then
        printf 'inactive (no PID file at %s)\n' "${PID_FILE}"
        return 0
    fi
    local raw_pid=""
    IFS= read -r raw_pid < "${PID_FILE}" || true
    raw_pid="${raw_pid//[[:space:]]/}"
    if [[ ! "${raw_pid}" =~ ^[0-9]+$ ]]; then
        printf 'stopped (invalid PID file at %s)\n' "${PID_FILE}"
        return 0
    fi
    if kill -0 "${raw_pid}" 2>/dev/null; then
        printf 'running (pid %s, pid_file=%s)\n' "${raw_pid}" "${PID_FILE}"
        return 0
    fi
    printf 'stopped (stale pid %s in %s)\n' "${raw_pid}" "${PID_FILE}"
    return 0
}

write_env_example() {
    local tmp_example="${ENV_EXAMPLE_FILE}.tmp.$$"
    cat > "${tmp_example}" <<'EOF'
# SPDX-License-Identifier: Apache-2.0
# Omnibus — Pure-Harness Slack Blocker Watcher Environment Template
#
# Copy to slack-watcher.env with mode 0600 (never commit real webhook URLs):
#   cp ~/.config/omnibus/slack-watcher.env.example ~/.config/omnibus/slack-watcher.env
#   chmod 0600 ~/.config/omnibus/slack-watcher.env
#
# Required for live Slack notifications:
# SLACK_WEBHOOK_URL=
#
# Optional comma-separated infrastructure endpoints to health-check:
# SLACK_WATCH_ENDPOINTS=https://gitlab.example.com
#
# Optional: set to 1 on headless hosts without a Herdr socket:
# OMNIBUS_SLACK_DISABLE_HERDR_POLL=0
EOF
    chmod 0600 "${tmp_example}"
    mv -f "${tmp_example}" "${ENV_EXAMPLE_FILE}"
}

do_install() {
    local rendered
    rendered="$(render_unit)"

    if [ "${DRY_RUN}" = true ]; then
        echo "[dry-run] Planned action: install ${SERVICE_NAME}"
        echo "[dry-run] Target unit path:      ${UNIT_PATH}"
        echo "[dry-run] Config directory:      ${EFFECTIVE_CONFIG_DIR} (mode 0700 if created)"
        echo "[dry-run] Example env template:  ${ENV_EXAMPLE_FILE} (mode 0600)"
        if [ -f "${ENV_FILE}" ]; then
            echo "[dry-run] Existing env file:     ${ENV_FILE} (preserved untouched)"
        else
            echo "[dry-run] Optional env file:     ${ENV_FILE} (not created automatically)"
        fi
        echo "[dry-run] Service activation:    systemctl --user daemon-reload && systemctl --user enable --now ${SERVICE_NAME} (or WSL2 fallback if inactive)"
        echo "--- Rendered ${SERVICE_NAME} ---"
        printf '%s\n' "${rendered}"
        return 0
    fi

    if [ ! -d "${EFFECTIVE_CONFIG_DIR}" ]; then
        mkdir -p "${EFFECTIVE_CONFIG_DIR}"
        chmod 0700 "${EFFECTIVE_CONFIG_DIR}"
    fi

    write_env_example

    if [ -f "${ENV_FILE}" ]; then
        echo "Preserved existing ${ENV_FILE} without modification."
    else
        echo "Wrote template ${ENV_EXAMPLE_FILE} (copy to ${ENV_FILE} with chmod 0600 to configure SLACK_WEBHOOK_URL)."
    fi

    mkdir -p "${EFFECTIVE_UNIT_DIR}"
    local tmp_unit="${UNIT_PATH}.tmp.$$"
    printf '%s\n' "${rendered}" > "${tmp_unit}"
    chmod 0644 "${tmp_unit}"
    mv -f "${tmp_unit}" "${UNIT_PATH}"
    echo "Installed unit file: ${UNIT_PATH}"

    if systemd_user_active; then
        local sc_bin
        sc_bin="$(resolve_systemctl)"
        "${sc_bin}" --user daemon-reload
        "${sc_bin}" --user enable --now "${SERVICE_NAME}"
        echo "Enabled and started ${SERVICE_NAME} via systemctl --user."
    else
        echo "systemd --user session is inactive (e.g. WSL2 non-systemd environment)."
        echo "Launch the watcher in the background with:"
        echo "  $(wsl2_launch_cmd)"
    fi
}

do_uninstall() {
    if [ "${DRY_RUN}" = true ]; then
        echo "[dry-run] Planned action: uninstall ${SERVICE_NAME}"
        echo "[dry-run] Stop/disable via systemctl --user if active"
        echo "[dry-run] Remove unit file: ${UNIT_PATH}"
        echo "[dry-run] Preserve user config: ${ENV_FILE}"
        return 0
    fi

    if systemd_user_active; then
        local sc_bin
        sc_bin="$(resolve_systemctl)"
        "${sc_bin}" --user stop "${SERVICE_NAME}" >/dev/null 2>&1 || true
        "${sc_bin}" --user disable "${SERVICE_NAME}" >/dev/null 2>&1 || true
    fi

    if [ -f "${UNIT_PATH}" ]; then
        rm -f "${UNIT_PATH}"
        echo "Removed unit file: ${UNIT_PATH}"
    else
        echo "Unit file already absent: ${UNIT_PATH}"
    fi

    if systemd_user_active; then
        local sc_bin
        sc_bin="$(resolve_systemctl)"
        "${sc_bin}" --user daemon-reload >/dev/null 2>&1 || true
    fi
}

do_status() {
    local unit_state="not installed"
    if [ -f "${UNIT_PATH}" ]; then
        unit_state="installed"
    fi

    local runtime_mode="non-systemd (WSL2/PID fallback)"
    local daemon_state=""
    if systemd_user_active; then
        runtime_mode="systemd --user"
        local sc_bin active_out enabled_out
        sc_bin="$(resolve_systemctl)"
        active_out="$("${sc_bin}" --user is-active "${SERVICE_NAME}" 2>/dev/null || true)"
        enabled_out="$("${sc_bin}" --user is-enabled "${SERVICE_NAME}" 2>/dev/null || true)"
        active_out="${active_out:-inactive}"
        enabled_out="${enabled_out:-disabled}"
        daemon_state="${active_out} (enabled=${enabled_out})"
    else
        daemon_state="$(read_pid_status)"
    fi

    local env_file_state="absent"
    if [ -f "${ENV_FILE}" ]; then
        env_file_state="present"
    fi

    local webhook_state="not configured"
    local wh_src=""
    if wh_src="$(webhook_configured_source)"; then
        webhook_state="configured (source=${wh_src})"
    fi

    echo "Service Unit:       ${unit_state} (${UNIT_PATH})"
    echo "Runtime Mode:       ${runtime_mode}"
    echo "Daemon State:       ${daemon_state}"
    echo "Environment File:   ${env_file_state} (${ENV_FILE})"
    echo "SLACK_WEBHOOK_URL:  ${webhook_state}"
}

case "${ACTION}" in
    install)
        do_install
        ;;
    uninstall)
        do_uninstall
        ;;
    status)
        do_status
        ;;
    *)
        print_usage >&2
        exit 2
        ;;
esac
