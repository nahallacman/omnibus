// SPDX-License-Identifier: Apache-2.0
"use strict";

/**
 * Cross-OS zero-dependency Node launcher for Omnibus Tier 2 Python shims.
 *
 * Designed to run under Antigravity's bundled `agy-node` (or system `node`)
 * across Windows 11, macOS, and Linux. Uses the confined `$PLUGIN_DATA/venv-<version>`
 * (or legacy `$PLUGIN_DATA/venv`) interpreter on hot paths when `.ready-<version>`
 * is valid, and falls back to safe manual PATH walking for Python >= 3.11 while
 * skipping Windows Microsoft Store alias stubs (exit 9009) and never searching CWD.
 * Keeps stdout 100% pristine for MCP stdio JSON-RPC.
 */

const { spawn, spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const MIN_PYTHON_PROBE =
  "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)";
const TOTAL_PROBE_BUDGET_MS = 2500;
const PER_CANDIDATE_TIMEOUT_MS = 1200;
const SEMVER_RE = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;
const POSIX_PY_NAME_RE = /^python(?:3(?:\.\d+)?)?$/;
const WIN_ABS_DRIVE_RE = /^[A-Za-z]:[\\/]/;
const SCRIPT_PLUGIN_ROOT = path.resolve(__dirname, "..");

function logErr(message) {
  process.stderr.write(`[omnibus-launcher] ${message}\n`);
}

function isAbsoluteLocalPath(rawPath) {
  if (!rawPath || rawPath.includes("\0")) {
    return false;
  }
  if (rawPath.startsWith("\\\\") || rawPath.startsWith("//")) {
    return false;
  }
  if (process.platform === "win32") {
    return WIN_ABS_DRIVE_RE.test(rawPath);
  }
  return path.isAbsolute(rawPath);
}

function safeEnvPath(name) {
  let raw = String(process.env[name] || "").trim();
  // Reject empty strings, NUL-injected paths, and any ${ placeholder substring anywhere in the value.
  if (!raw || raw.includes("\0") || raw.includes("${")) {
    return null;
  }
  if (raw === "~") {
    raw = os.homedir();
  } else if (raw.startsWith("~/") || raw.startsWith("~\\")) {
    raw = path.join(os.homedir(), raw.slice(2));
  }
  // Reject relative paths, drive-relative paths, and UNC network shares so CWD cannot hijack plugin roots.
  if (!isAbsoluteLocalPath(raw)) {
    return null;
  }
  return path.resolve(raw);
}

function resolvePluginRoot() {
  return safeEnvPath("PLUGIN_ROOT") || SCRIPT_PLUGIN_ROOT;
}

function resolvePluginData() {
  return (
    safeEnvPath("PLUGIN_DATA") ||
    path.resolve(os.homedir(), ".omnibus", "plugin-data", "omnibus")
  );
}

function isConfinedInside(parentDir, targetPath) {
  const rel = path.relative(parentDir, targetPath);
  return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function hasParentSegment(targetPath) {
  return String(targetPath || "")
    .split(/[\\/]+/)
    .includes("..");
}

function expandPluginRootArg(arg, pluginRoot) {
  if (typeof arg !== "string") {
    return "";
  }
  if (arg.startsWith("${PLUGIN_ROOT}/") || arg.startsWith("${PLUGIN_ROOT}\\")) {
    const rel = arg.slice("${PLUGIN_ROOT}/".length);
    // Reject NUL bytes, traversal segments, or paths escaping pluginRoot when expanding ${PLUGIN_ROOT}.
    if (!rel || rel.includes("\0") || hasParentSegment(rel)) {
      return null;
    }
    const resolved = path.resolve(pluginRoot, rel);
    return isConfinedInside(pluginRoot, resolved) ? resolved : null;
  }
  // Resolve relative scripts/... arguments strictly against the launcher's own plugin root (never CWD).
  if (!path.isAbsolute(arg) && (arg.startsWith("scripts/") || arg.startsWith("scripts\\"))) {
    if (arg.includes("\0") || hasParentSegment(arg)) {
      return null;
    }
    const candidate = path.resolve(SCRIPT_PLUGIN_ROOT, arg);
    return isConfinedInside(SCRIPT_PLUGIN_ROOT, candidate) ? candidate : null;
  }
  return arg;
}

function isRegularExecutableFile(filePath) {
  try {
    const lst = fs.lstatSync(filePath);
    if (lst.isDirectory()) {
      return false;
    }
    if (lst.isSymbolicLink()) {
      const target = fs.realpathSync(filePath);
      const targetStat = fs.statSync(target);
      if (!targetStat.isFile()) {
        return false;
      }
      if (process.platform !== "win32") {
        fs.accessSync(target, fs.constants.X_OK);
      }
      return true;
    }
    if (!lst.isFile()) {
      return false;
    }
    if (process.platform !== "win32") {
      fs.accessSync(filePath, fs.constants.X_OK);
    }
    return true;
  } catch (_) {
    // Windows Store AppExecLink aliases can reject lstat/realpath while still being valid stat-able executables.
    if (process.platform === "win32") {
      try {
        return fs.statSync(filePath).isFile();
      } catch (_inner) {
        return false;
      }
    }
    return false;
  }
}

function resolveSafeExecutables(name) {
  const cleanedName = String(name || "").trim();
  // Reject blank names, NUL bytes, or path separators so resolution strictly inspects absolute PATH entries.
  if (!cleanedName || cleanedName.includes("\0") || cleanedName.includes("/") || cleanedName.includes("\\")) {
    return [];
  }
  const rawPath = String(process.env.PATH || "");
  if (!rawPath) {
    return [];
  }

  let candidateNames;
  if (process.platform === "win32") {
    const pathextRaw = String(process.env.PATHEXT || ".COM;.EXE;.BAT;.CMD");
    const exts = pathextRaw
      .split(path.delimiter)
      .map((ext) => ext.trim())
      .filter(Boolean);
    const lowerName = cleanedName.toLowerCase();
    const hasExt = exts.some((ext) => lowerName.endsWith(ext.toLowerCase()));
    candidateNames = hasExt ? [cleanedName] : exts.map((ext) => `${cleanedName}${ext.toLowerCase()}`);
  } else {
    candidateNames = [cleanedName];
  }

  const matches = [];
  const seen = new Set();
  for (const rawEntry of rawPath.split(path.delimiter)) {
    const entry = rawEntry.trim().replace(/^"+|"+$/g, "");
    // Skip empty, '.', relative, drive-relative, and UNC PATH entries so CWD is never searched.
    if (!entry || entry === "." || !isAbsoluteLocalPath(entry)) {
      continue;
    }
    let dirStat;
    try {
      dirStat = fs.statSync(entry);
    } catch (_) {
      continue;
    }
    if (!dirStat.isDirectory()) {
      continue;
    }
    for (const candName of candidateNames) {
      const candPath = path.join(entry, candName);
      const dedupeKey = process.platform === "win32" ? candPath.toLowerCase() : candPath;
      if (seen.has(dedupeKey)) {
        continue;
      }
      if (isRegularExecutableFile(candPath)) {
        seen.add(dedupeKey);
        matches.push(candPath);
      }
    }
  }
  return matches;
}

function resolveSafeExecutable(name) {
  const matches = resolveSafeExecutables(name);
  return matches.length > 0 ? matches[0] : null;
}

function parsePyvenvCfg(venvRoot) {
  try {
    const cfgPath = path.join(venvRoot, "pyvenv.cfg");
    const lst = fs.lstatSync(cfgPath);
    // Require pyvenv.cfg to be a non-symlink regular file strictly confined inside venvRoot.
    if (lst.isSymbolicLink() || !lst.isFile() || !isConfinedInside(venvRoot, fs.realpathSync(cfgPath))) {
      return { homeDir: null, exePath: null };
    }
    const text = fs.readFileSync(cfgPath, "utf8");
    let homeDir = null;
    let exePath = null;
    for (const line of text.split(/\r?\n/)) {
      const eqIdx = line.indexOf("=");
      if (eqIdx === -1) {
        continue;
      }
      const key = line.slice(0, eqIdx).trim().toLowerCase();
      const val = line.slice(eqIdx + 1).trim();
      if (!val || val.includes("\0")) {
        continue;
      }
      if (key === "home") {
        homeDir = val;
      } else if (key === "executable") {
        exePath = val;
      }
    }
    return { homeDir, exePath };
  } catch (_) {
    return { homeDir: null, exePath: null };
  }
}

function isTrustedPosixVenvSymlink(rawPy, realPy, venvRoot) {
  const { homeDir, exePath } = parsePyvenvCfg(venvRoot);
  if (!homeDir && !exePath) {
    return false;
  }
  if (exePath) {
    try {
      if (realPy === fs.realpathSync(exePath)) {
        return true;
      }
    } catch (_) {
      // Fall through to home-directory verification if executable path cannot be resolved.
    }
  }
  if (!homeDir) {
    return false;
  }
  let homeResolved;
  try {
    homeResolved = fs.realpathSync(homeDir);
  } catch (_) {
    return false;
  }
  if (path.dirname(realPy) === homeResolved && POSIX_PY_NAME_RE.test(path.basename(realPy))) {
    return true;
  }
  // Follow chained symlinks (e.g. venv/bin/python -> python3 -> <home>/python3.11) safely.
  let current = rawPy;
  for (let step = 0; step < 8; step += 1) {
    let lst;
    try {
      lst = fs.lstatSync(current);
    } catch (_) {
      return false;
    }
    if (!lst.isSymbolicLink()) {
      break;
    }
    let nextPath;
    let nextParent;
    try {
      const linkTarget = fs.readlinkSync(current);
      nextPath = path.isAbsolute(linkTarget)
        ? linkTarget
        : path.resolve(path.dirname(current), linkTarget);
      nextParent = fs.realpathSync(path.dirname(nextPath));
    } catch (_) {
      return false;
    }
    if (nextParent === homeResolved) {
      try {
        const nextReal = fs.realpathSync(nextPath);
        // Require both the link entry and final resolved binary in home to match standard python names.
        return (
          nextReal === realPy &&
          POSIX_PY_NAME_RE.test(path.basename(nextPath)) &&
          POSIX_PY_NAME_RE.test(path.basename(nextReal))
        );
      } catch (_) {
        return false;
      }
    }
    if (!isConfinedInside(venvRoot, nextParent)) {
      return false;
    }
    current = nextPath;
  }
  return false;
}

function validateStampForVenvRoot(stamp, venvPath, realPluginData) {
  const venvLstat = fs.lstatSync(venvPath);
  if (venvLstat.isSymbolicLink() || !venvLstat.isDirectory()) {
    return null;
  }
  const venvRoot = fs.realpathSync(venvPath);
  if (!isConfinedInside(realPluginData, venvRoot)) {
    return null;
  }

  const rawPy = stamp.python.trim();
  // Reject blank, NUL-injected, relative, or parent-traversing interpreter paths.
  if (!rawPy || rawPy.includes("\0") || !isAbsoluteLocalPath(rawPy) || hasParentSegment(rawPy)) {
    return null;
  }
  if (!fs.statSync(rawPy).isFile()) {
    return null;
  }
  const pyParent = fs.realpathSync(path.dirname(rawPy));
  const pyBase = path.basename(rawPy);
  if (!isConfinedInside(venvRoot, pyParent)) {
    return null;
  }
  if (process.platform === "win32") {
    // Support both standard Windows venv (Scripts/python.exe) and MSYS2/UCRT64 layout (bin/python.exe).
    const allowedDirs = [path.join(venvRoot, "Scripts"), path.join(venvRoot, "bin")]
      .filter((dir) => fs.existsSync(dir))
      .map((dir) => fs.realpathSync(dir).toLowerCase());
    if (!allowedDirs.includes(pyParent.toLowerCase()) || pyBase.toLowerCase() !== "python.exe") {
      return null;
    }
  } else {
    const expectedBin = fs.realpathSync(path.join(venvRoot, "bin"));
    if (pyParent !== expectedBin || !POSIX_PY_NAME_RE.test(pyBase)) {
      return null;
    }
  }

  const realPy = fs.realpathSync(rawPy);
  if (process.platform === "win32") {
    if (!isConfinedInside(venvRoot, realPy)) {
      return null;
    }
  } else if (!isConfinedInside(venvRoot, realPy)) {
    // Allow external symlink target on POSIX only when anchored via non-symlink venv/pyvenv.cfg.
    const isTrusted =
      fs.lstatSync(rawPy).isSymbolicLink() &&
      isTrustedPosixVenvSymlink(rawPy, realPy, venvRoot);
    if (!isTrusted) {
      return null;
    }
  }

  const rawHooks = stamp.hooks_py.trim();
  // Validate stamp.hooks_py strictly inside venvRoot so partial/corrupt venvs never execute untrusted code.
  if (!rawHooks || rawHooks.includes("\0") || !isAbsoluteLocalPath(rawHooks) || hasParentSegment(rawHooks)) {
    return null;
  }
  if (!fs.statSync(rawHooks).isFile()) {
    return null;
  }
  const realHooks = fs.realpathSync(rawHooks);
  if (!isConfinedInside(venvRoot, realHooks)) {
    return null;
  }

  return { cmd: path.join(pyParent, pyBase), prefixArgs: [], cached: true };
}

function findCachedVenvPython(pluginRoot) {
  try {
    const manifestPath = path.join(pluginRoot, "plugin.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const version = manifest && typeof manifest.version === "string" ? manifest.version : "";
    if (!SEMVER_RE.test(version)) {
      return null;
    }
    const pluginData = resolvePluginData();
    const stampPath = path.join(pluginData, `.ready-${version}`);
    if (!fs.existsSync(stampPath)) {
      return null;
    }
    const stamp = JSON.parse(fs.readFileSync(stampPath, "utf8"));
    // Require matching SemVer plus string python and hooks_py entries before trusting the cached venv.
    if (
      !stamp ||
      stamp.version !== version ||
      typeof stamp.python !== "string" ||
      typeof stamp.hooks_py !== "string"
    ) {
      return null;
    }

    const realPluginData = fs.realpathSync(pluginData);
    // Prefer version-pinned venv-<version> first, falling back to legacy venv for upgrade compatibility.
    for (const dirName of [`venv-${version}`, "venv"]) {
      const venvPath = path.join(pluginData, dirName);
      if (!fs.existsSync(venvPath)) {
        continue;
      }
      try {
        const matched = validateStampForVenvRoot(stamp, venvPath, realPluginData);
        if (matched) {
          return matched;
        }
      } catch (_) {
        continue;
      }
    }
    return null;
  } catch (_) {
    return null;
  }
}

function buildCandidates() {
  const candidates = [];
  const seen = new Set();
  const pushCandidate = (cmd, prefixArgs) => {
    const key = `${process.platform === "win32" ? cmd.toLowerCase() : cmd}::${prefixArgs.join(" ")}`;
    if (!seen.has(key)) {
      seen.add(key);
      candidates.push({ cmd, prefixArgs });
    }
  };

  const envPy = String(process.env.OMNIBUS_PYTHON || "").trim();
  // Validate OMNIBUS_PYTHON strictly: reject NUL bytes and ${ placeholders, and resolve bare names safely via PATH.
  if (envPy && !envPy.includes("\0") && !envPy.includes("${")) {
    if (isAbsoluteLocalPath(envPy)) {
      if (isRegularExecutableFile(envPy)) {
        pushCandidate(path.resolve(envPy), []);
      }
    } else if (!envPy.includes("/") && !envPy.includes("\\")) {
      for (const resolved of resolveSafeExecutables(envPy)) {
        pushCandidate(resolved, []);
      }
    }
  }

  const specs =
    process.platform === "win32"
      ? [
          { name: "py", prefixArgs: ["-3"] },
          { name: "python3", prefixArgs: [] },
          { name: "python", prefixArgs: [] },
        ]
      : [
          { name: "python3", prefixArgs: [] },
          { name: "python", prefixArgs: [] },
        ];

  for (const spec of specs) {
    for (const resolved of resolveSafeExecutables(spec.name)) {
      pushCandidate(resolved, spec.prefixArgs);
    }
  }
  return candidates;
}

function findPython311(pluginRoot, allowCachedFastPath) {
  const envPy = String(process.env.OMNIBUS_PYTHON || "").trim();
  const hasExplicitEnvPy = Boolean(envPy && !envPy.includes("\0") && !envPy.includes("${"));
  // Skip cached venv fast-path when OMNIBUS_PYTHON is explicitly set so caller override takes precedence.
  if (allowCachedFastPath && !hasExplicitEnvPy) {
    const cached = findCachedVenvPython(pluginRoot);
    if (cached) {
      return cached;
    }
  }
  const probeStart = Date.now();
  const probeCwd = os.homedir();
  for (const candidate of buildCandidates()) {
    const remainingMs = TOTAL_PROBE_BUDGET_MS - (Date.now() - probeStart);
    if (remainingMs <= 0) {
      break;
    }
    const timeoutMs = Math.min(PER_CANDIDATE_TIMEOUT_MS, remainingMs);
    const res = spawnSync(
      candidate.cmd,
      [...candidate.prefixArgs, "-I", "-c", MIN_PYTHON_PROBE],
      {
        cwd: probeCwd,
        stdio: "ignore",
        timeout: timeoutMs,
        windowsHide: true,
      }
    );
    // Require exact exit code 0 without spawn errors so Store stubs (exit 9009) and Python < 3.11 are skipped.
    if (!res.error && res.status === 0) {
      return candidate;
    }
  }
  return null;
}

function resolveWindowsTaskkillPath(env = process.env) {
  const sourceEnv = env && typeof env === "object" ? env : process.env;
  const rawRoot =
    String(sourceEnv.SystemRoot || "").trim() ||
    String(sourceEnv.SYSTEMROOT || "").trim() ||
    String(sourceEnv.WINDIR || "").trim() ||
    String(sourceEnv.windir || "").trim();
  // Require an absolute Windows drive root without NUL bytes, placeholders, or parent traversal.
  if (
    !rawRoot ||
    rawRoot.includes("\0") ||
    rawRoot.includes("${") ||
    !WIN_ABS_DRIVE_RE.test(rawRoot) ||
    hasParentSegment(rawRoot)
  ) {
    return null;
  }
  const candidate = path.win32.join(rawRoot, "System32", "taskkill.exe");
  if (!isRegularExecutableFile(candidate)) {
    return null;
  }
  return candidate;
}

function terminateChildTree(child, signal = "SIGTERM", opts = {}) {
  if (!child || typeof child.kill !== "function") {
    return { method: "none", ok: false };
  }
  if (child.killed) {
    return { method: "already_killed", ok: true };
  }
  // Reject non-integer or non-positive PIDs before signaling or invoking process-tree termination.
  const pid = child.pid;
  if (typeof pid !== "number" || !Number.isInteger(pid) || pid <= 0) {
    return { method: "invalid_pid", ok: false };
  }

  const targetPlatform = typeof opts.platform === "string" ? opts.platform : process.platform;
  if (targetPlatform !== "win32") {
    try {
      child.kill(signal);
      return { method: "kill", ok: true };
    } catch (_) {
      return { method: "kill", ok: false };
    }
  }

  const taskkillPath = Object.prototype.hasOwnProperty.call(opts, "taskkillPath")
    ? opts.taskkillPath
    : resolveWindowsTaskkillPath(opts.env);
  const runSync = typeof opts.spawnSync === "function" ? opts.spawnSync : spawnSync;
  // Require a validated absolute Windows path to System32\taskkill.exe (never bare "taskkill" from CWD/PATH).
  if (
    typeof taskkillPath === "string" &&
    !taskkillPath.includes("\0") &&
    WIN_ABS_DRIVE_RE.test(taskkillPath) &&
    !hasParentSegment(taskkillPath)
  ) {
    try {
      const res = runSync(taskkillPath, ["/PID", String(pid), "/T", "/F"], {
        cwd: os.homedir(),
        stdio: "ignore",
        timeout: 3000,
        windowsHide: true,
      });
      // Treat taskkill as successful only when spawn succeeded with exact exit status 0.
      if (res && !res.error && res.status === 0) {
        return { method: "taskkill", ok: true, taskkillPath };
      }
    } catch (_) {
      // Fall through to child.kill(signal) when taskkill invocation raises unexpectedly.
    }
  }

  try {
    child.kill(signal);
    return { method: "kill_fallback", ok: true };
  } catch (_) {
    return { method: "kill_fallback", ok: false };
  }
}

function main(argv) {
  if (argv.length === 0) {
    logErr("Usage: launch_python.cjs [--probe-python | [-S] <script.py> [args...]]");
    return 2;
  }

  const pluginRoot = resolvePluginRoot();
  const isProbeOnly = argv[0] === "--probe-python";
  const selected = findPython311(pluginRoot, !isProbeOnly);
  if (!selected) {
    logErr(
      "Python 3.11+ was not found on PATH (or only a Windows Store alias stub was detected). " +
        "Install Python 3.11+ (Windows: `winget install Python.Python.3.12`, macOS: `brew install python@3.12`, " +
        "Linux: install `python3` >= 3.11) or set OMNIBUS_PYTHON to your Python 3.11+ executable path."
    );
    return 2;
  }

  if (isProbeOnly) {
    process.stdout.write(JSON.stringify({ ok: true, cmd: selected.cmd, prefixArgs: selected.prefixArgs }) + "\n");
    return 0;
  }

  const forwardedArgs = [];
  for (const item of argv) {
    const expanded = expandPluginRootArg(item, pluginRoot);
    if (expanded === null) {
      logErr(`Refusing unsafe plugin script path argument: ${item}`);
      return 2;
    }
    forwardedArgs.push(expanded);
  }
  const child = spawn(selected.cmd, [...selected.prefixArgs, ...forwardedArgs], {
    stdio: "inherit",
    env: process.env,
    windowsHide: true,
  });

  let childExited = false;
  const forwardSignal = (sig) => {
    if (childExited || child.killed) {
      return;
    }
    try {
      terminateChildTree(child, sig);
    } catch (_) {
      // Ignore already-exited child signal race during host shutdown.
    }
  };
  process.on("SIGINT", () => forwardSignal("SIGINT"));
  process.on("SIGTERM", () => forwardSignal("SIGTERM"));
  if (process.platform !== "win32") {
    process.on("SIGHUP", () => forwardSignal("SIGHUP"));
  }

  child.on("error", (err) => {
    childExited = true;
    logErr(`Failed to spawn ${selected.cmd}: ${err.message}`);
    process.exit(2);
  });
  child.on("exit", (code, signal) => {
    childExited = true;
    if (typeof code === "number") {
      process.exit(code);
    }
    logErr(`Child terminated by signal ${signal || "unknown"}`);
    process.exit(1);
  });
  return null;
}

if (require.main === module) {
  const syncCode = main(process.argv.slice(2));
  if (typeof syncCode === "number") {
    process.exitCode = syncCode;
  }
} else {
  module.exports = {
    TOTAL_PROBE_BUDGET_MS,
    buildCandidates,
    expandPluginRootArg,
    findCachedVenvPython,
    findPython311,
    isAbsoluteLocalPath,
    main,
    resolveSafeExecutable,
    resolveSafeExecutables,
    resolveWindowsTaskkillPath,
    safeEnvPath,
    terminateChildTree,
  };
}
