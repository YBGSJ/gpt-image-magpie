/**
 * Standalone DSH-compatible HTTP password + TOTP authentication adapter.
 * No DSH service, no Playwright and no Codex CLI process.
 *
 * The Python worker was adapted from yang0/chatgpt2api-dsh and retains the
 * Platform OAuth client and curl_cffi request flow. Platform tokens are NOT
 * assumed to be accepted by the Codex backend: callers must validate them
 * against the actual model endpoint before placing accounts in the pool.
 */
import { spawn } from "node:child_process";
import { readFile, mkdir, access } from "node:fs/promises";
import { homedir, platform } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const PYDIR = join(dirname(fileURLToPath(import.meta.url)), "../python");
const WORKER = join(PYDIR, "auth_worker.py");
const REQUIREMENTS = join(PYDIR, "requirements.txt");
const ROOT = process.env.MAGPIE_GPTFREE_HOME || join(homedir(), ".magpie-gptfree");
const VENV = join(ROOT, "python-venv");
const VENV_BIN = platform() === "win32" ? join(VENV, "Scripts", "python.exe") : join(VENV, "bin", "python");
let setup = null;

async function exists(path) {
  try { await access(path); return true; } catch { return false; }
}

/**
 * Run a helper process and resolve with its stdout.
 *
 * The failure message deliberately distinguishes "timed out" from "exited
 * non-zero" and carries a short tail of stderr: the first-run virtualenv/pip
 * setup is the most common failure users hit (no network, corporate proxy,
 * missing build tool), and the old code reported every one of those as the
 * single opaque string "Python authentication worker stopped".
 *
 * @param label human-readable purpose, used in error messages.
 */
function run(command, args, { input = "", timeout = 120000, signal, label = "Python 运行环境" } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"], shell: false, windowsHide: true,
      signal, env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1", PYTHONUNBUFFERED: "1" },
    });
    let stdout = "", stderr = "", ended = false, timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill(); }, timeout);
    timer.unref?.();
    function finish(err, output) {
      if (ended) return;
      ended = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(output);
    }
    /** Last meaningful stderr line, trimmed and bounded for a GUI message. */
    function stderrTail() {
      const lines = stderr.split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
      const last = lines[lines.length - 1] || "";
      return last.length > 160 ? last.slice(0, 160) + "…" : last;
    }
    child.once("error", (err) => {
      if (err?.name === "AbortError") return finish(err);
      finish(new Error(`${label}无法启动：${err?.code === "ENOENT" ? "找不到 " + command : String(err?.message || err).slice(0, 120)}`));
    });
    child.stdout.on("data", (part) => {
      stdout += String(part);
      if (stdout.length > 1024 * 1024) child.kill();
    });
    child.stderr.on("data", (part) => {
      stderr += String(part);
      if (stderr.length > 1024 * 1024) child.kill();
    });
    child.once("close", (code) => {
      if (code !== 0) {
        const detail = stderrTail();
        const reason = timedOut
          ? `${label}超时（${Math.round(timeout / 1000)} 秒未完成）`
          : `${label}退出（代码 ${code}）`;
        finish(new Error(detail ? `${reason}：${detail}` : reason));
      } else finish(null, stdout);
    });
    child.stdin.on("error", () => {});
    child.stdin.end(input);
  });
}

async function locatePython() {
  if (process.env.MAGPIE_GPTFREE_PYTHON) {
    const python = process.env.MAGPIE_GPTFREE_PYTHON;
    await run(python, ["-c", "import sys;print(sys.version_info.major)"], { timeout: 15000, label: "MAGPIE_GPTFREE_PYTHON" });
    return { python, prefix: [] };
  }
  const candidates = platform() === "win32" ?
    [{ python: "py", prefix: ["-3"] }, { python: "python", prefix: [] }] :
    [{ python: "python3", prefix: [] }, { python: "python", prefix: [] }];
  for (const candidate of candidates) {
    try {
      const out = await run(candidate.python, [...candidate.prefix, "-c", "import sys;print(sys.version_info.major)"], { timeout: 15000, label: "Python 3" });
      if (out.trim() === "3") return candidate;
    } catch {}
  }
  throw new Error("未找到可用 Python 3，GPTFree 的 HTTP 登录运行环境无法初始化");
}

async function ensureWorkerPython() {
  if (await exists(VENV_BIN)) {
    try {
      await run(VENV_BIN, ["-c", "import curl_cffi"], { timeout: 15000, label: "GPT号池 Python 环境" });
      return VENV_BIN;
    } catch {}
  }
  await mkdir(ROOT, { recursive: true, mode: 0o700 });
  const base = await locatePython();
  if (!(await exists(VENV_BIN)))
    await run(base.python, [...base.prefix, "-m", "venv", VENV], { timeout: 180000, label: "创建 Python 虚拟环境" });
  // Installer writes only to GPTFree's own isolated Python environment.
  // No DSH instance, global pip configuration or parent app is modified.
  await run(VENV_BIN, ["-m", "pip", "install", "--disable-pip-version-check",
    "-r", REQUIREMENTS], { timeout: 300000, label: "安装 curl_cffi 依赖（首次运行需要联网）" });
  await run(VENV_BIN, ["-c", "import curl_cffi"], { timeout: 15000, label: "校验 curl_cffi" });
  return VENV_BIN;
}

/**
 * Resolve the worker interpreter, preparing the virtualenv on first use.
 *
 * First-run preparation (venv + pip install) is the single most common cause of
 * a long hang: it runs inside the request path but used to sit outside every
 * caller's timeout, so a slow or blocked PyPI produced a spinner that never
 * explained itself. Two changes:
 *   1. A preparation deadline, so the wait is bounded and the error is explicit.
 *   2. Progress is observable via `workerPythonStatus()` so the GUI can say
 *      "preparing the Python environment" instead of looking frozen.
 */
export const PY_ENV_PREPARE_TIMEOUT_MS = 420_000;
const workerStatus = { state: "idle", detail: "", startedAt: 0 };

/** Snapshot of the interpreter-preparation state, for GUI/progress reporting. */
export function workerPythonStatus() {
  return { ...workerStatus };
}

export async function workerPython() {
  if (!setup) {
    workerStatus.state = "preparing";
    workerStatus.detail = "正在准备 Python 运行环境（首次运行需要下载 curl_cffi）";
    workerStatus.startedAt = Date.now();
    // One deadline for the whole preparation, created once with the attempt so
    // concurrent callers share it instead of each arming another timer.
    setup = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error(
        "Python 运行环境准备超时（7 分钟）。请检查网络能否访问 PyPI，或在离线环境预先准备 "
        + (process.env.MAGPIE_GPTFREE_HOME || "~/.magpie-gptfree") + "/python-venv")), PY_ENV_PREPARE_TIMEOUT_MS);
      timer.unref?.();
      ensureWorkerPython().then(
        (value) => { clearTimeout(timer); resolve(value); },
        (error) => { clearTimeout(timer); reject(error); },
      );
    }).then(
      (value) => {
        workerStatus.state = "ready";
        workerStatus.detail = "";
        return value;
      },
      (error) => {
        setup = null;
        workerStatus.state = "failed";
        workerStatus.detail = String(error?.message || error).slice(0, 200);
        throw error;
      },
    );
  }
  return setup;
}

export function normalizeWorkerResult(raw) {
  let parsed;
  try { parsed = JSON.parse(String(raw)); }
  catch { throw new Error("DSH HTTP 登录后端返回无效数据"); }
  if (parsed?.ok !== true)
    throw new Error("DSH HTTP 授权未完成（" + String(parsed?.error || "auth_failed").slice(0, 80) + "）");
  const accessToken = String(parsed.access_token || "");
  if (!accessToken || accessToken.length > 16384)
    throw new Error("HTTP 登录成功，但没有返回可用 access_token");
  return {
    access: accessToken,
    refresh: String(parsed.refresh_token || ""),
    id: String(parsed.id_token || ""),
  };
}

export async function loginHTTPAccount(account, { signal, proxy = "",
  worker = run, python = workerPython } = {}) {
  if (!account?.email || !account?.password)
    throw new Error("HTTP 登录需要邮箱和密码");
  if (signal?.aborted) throw new Error("HTTP 登录已取消");
  const command = await python();
  // One account per isolated worker so a failed account does not invalidate
  // a whole TXT batch. Input is never an argv argument or a log message.
  const output = await worker(command, [WORKER], {
    input: JSON.stringify({
      action: "authenticate", email: account.email, password: account.password,
      totp_secret: account.totp || "", proxy,
    }),
    timeout: 180000, signal,
  });
  const tokens = normalizeWorkerResult(output);
  return { tokens, email: account.email };
}
