/**
 * RSIAgent OpenCode V1 Plugin (@opencode-ai/plugin 1.19.6 contract)
 * References: plan2:P2-8, plan2:D-96, plan2:D-115, plan2:UV-22, plan2:UV-32
 *
 * Zero-dependency ESM module for Node 26.10.0 / Bun.
 * Invokes the `rsia` CLI via execFile (never via a shell) and fails open so
 * host sessions are never blocked when `rsia serve` is unavailable.
 */

import { execFile } from "node:child_process";

const MAX_TRACKED_SESSIONS = 512;
const DEFAULT_RECALL_TIMEOUT_MS = 2500;
const DEFAULT_CAPTURE_TIMEOUT_MS = 9500;
const MULTI_SCOPE_CAPTURE_WARNING =
  "note: multiple --scope values configured; capture omits --scope and uses project-derived scope";

export const OPENCODE_TOOL_CLASS_MAP = Object.freeze({
  bash: "exec",
  edit: "edit",
  write: "edit",
  patch: "edit",
  multiedit: "edit",
  read: "read",
  grep: "search",
  glob: "search",
  list: "search",
});

/**
 * Classifies an OpenCode V1 tool name into the canonical RSIAgent tool_class.
 * @param {string} toolName
 * @returns {"exec"|"edit"|"read"|"search"|"other"}
 */
export function classifyOpenCodeTool(toolName) {
  if (typeof toolName !== "string") {
    return "other";
  }
  return OPENCODE_TOOL_CLASS_MAP[toolName] ?? "other";
}

function defaultExecRunner(bin, args, stdinText, timeoutMs) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (!settled) {
        settled = true;
        resolve(result);
      }
    };
    let child;
    try {
      child = execFile(
        bin,
        args,
        {
          timeout: timeoutMs,
          maxBuffer: 2 * 1024 * 1024,
          windowsHide: true,
        },
        (error, stdout, stderr) => {
          const code =
            error && typeof error.code === "number"
              ? error.code
              : error
                ? 1
                : 0;
          done({
            code,
            stdout: typeof stdout === "string" ? stdout : "",
            stderr: typeof stderr === "string" ? stderr : "",
          });
        },
      );
    } catch {
      done({ code: 1, stdout: "", stderr: "spawn_failed" });
      return;
    }
    if (child.stdin) {
      child.stdin.on("error", () => {});
      child.stdin.end(stdinText, "utf8");
    }
  });
}

function parseScopes(raw) {
  if (Array.isArray(raw)) {
    return raw.filter((s) => typeof s === "string" && s.length > 0);
  }
  if (typeof raw === "string" && raw.length > 0) {
    return raw
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
  }
  return [];
}

function resolveConfig(options = {}, env = process.env) {
  return {
    rsiaBin: options.rsiaBin || env.RSIA_BIN || "rsia",
    endpoint: options.endpoint || env.RSIA_ENDPOINT || "",
    agentTokenFile: options.agentTokenFile || env.RSIA_AGENT_TOKEN_FILE || "",
    hostTokenFile: options.hostTokenFile || env.RSIA_HOST_TOKEN_FILE || "",
    stateDir: options.stateDir || env.RSIA_STATE_DIR || "",
    bankId: options.bankId || env.RSIA_BANK_ID || "",
    scopes: parseScopes(options.scopes ?? env.RSIA_SCOPES),
    cwd: options.cwd || "",
    hostVersion: options.hostVersion || env.RSIA_OPENCODE_VERSION || null,
    recallTimeoutMs: options.recallTimeoutMs ?? DEFAULT_RECALL_TIMEOUT_MS,
    captureTimeoutMs: options.captureTimeoutMs ?? DEFAULT_CAPTURE_TIMEOUT_MS,
    runCommand: options.runCommand || defaultExecRunner,
    writeStderr:
      typeof options.writeStderr === "function"
        ? options.writeStderr
        : (line) => {
            process.stderr.write(`${line}\n`);
          },
  };
}

function recallArgs(cfg) {
  const args = [
    "recall",
    "--tool",
    "opencode",
    "--part",
    "all",
    "--endpoint",
    cfg.endpoint,
    "--token-file",
    cfg.agentTokenFile,
    "--state-dir",
    cfg.stateDir,
  ];
  if (cfg.bankId) {
    args.push("--bank-id", cfg.bankId);
  }
  for (const scope of cfg.scopes) {
    args.push("--scope", scope);
  }
  return args;
}

function captureArgs(cfg, phase) {
  const args = [
    "capture",
    "--tool",
    "opencode",
    "--phase",
    phase,
    "--endpoint",
    cfg.endpoint,
    "--host-token-file",
    cfg.hostTokenFile,
    "--state-dir",
    cfg.stateDir,
  ];
  if (cfg.bankId) {
    args.push("--bank-id", cfg.bankId);
  }
  if (cfg.scopes.length === 1) {
    args.push("--scope", cfg.scopes[0]);
  }
  return args;
}

function extractPromptFromMessage(input, output) {
  if (Array.isArray(output?.parts)) {
    const texts = [];
    for (const part of output.parts) {
      if (part && part.type === "text" && typeof part.text === "string") {
        texts.push(part.text);
      }
    }
    const joined = texts.join("\n").trim();
    if (joined.length > 0) {
      return joined;
    }
  }
  if (typeof input?.prompt === "string" && input.prompt.length > 0) {
    return input.prompt;
  }
  if (typeof output?.message?.content === "string" && output.message.content.length > 0) {
    return output.message.content;
  }
  return "";
}

function formatModel(model) {
  if (typeof model === "string" && model.length > 0) {
    return model.slice(0, 128);
  }
  if (model && typeof model === "object") {
    const provider = typeof model.providerID === "string" ? model.providerID : "";
    const modelId = typeof model.modelID === "string" ? model.modelID : "";
    if (provider && modelId) {
      return `${provider}/${modelId}`.slice(0, 128);
    }
    if (modelId) {
      return modelId.slice(0, 128);
    }
  }
  return null;
}

function rememberBounded(collection, key, value) {
  if (collection instanceof Set) {
    if (collection.size >= MAX_TRACKED_SESSIONS && !collection.has(key)) {
      const oldest = collection.values().next().value;
      if (oldest !== undefined) {
        collection.delete(oldest);
      }
    }
    collection.add(key);
    return;
  }
  if (collection.size >= MAX_TRACKED_SESSIONS && !collection.has(key)) {
    const oldest = collection.keys().next().value;
    if (oldest !== undefined) {
      collection.delete(oldest);
    }
  }
  collection.set(key, value);
}

/**
 * Creates the OpenCode V1 plugin hooks object implementing @opencode-ai/plugin.
 * @param {object} [pluginCtx] OpenCode PluginInput (directory, worktree, client, etc.)
 * @param {object} [options] Explicit configuration override (for tests or wrappers)
 */
export function createRsiaOpenCodePlugin(pluginCtx = {}, options = {}) {
  const cfg = resolveConfig(options);
  const defaultCwd =
    cfg.cwd ||
    (typeof pluginCtx?.worktree === "string" && pluginCtx.worktree.startsWith("/")
      ? pluginCtx.worktree
      : typeof pluginCtx?.directory === "string" && pluginCtx.directory.startsWith("/")
        ? pluginCtx.directory
        : process.cwd());

  const startedSessions = new Set();
  const turnRecallBySession = new Map();
  const sessionMeta = new Map();
  let multiScopeCaptureWarned = false;

  const hasRecallConfig = Boolean(cfg.endpoint && cfg.agentTokenFile && cfg.stateDir);
  const hasCaptureConfig = Boolean(cfg.endpoint && cfg.hostTokenFile && cfg.stateDir);

  function captureArgsWithNotice(phase) {
    if (cfg.scopes.length > 1 && !multiScopeCaptureWarned) {
      multiScopeCaptureWarned = true;
      try {
        cfg.writeStderr(MULTI_SCOPE_CAPTURE_WARNING);
      } catch {
        // Never block host execution if stderr sink fails.
      }
    }
    return captureArgs(cfg, phase);
  }

  async function ensureSessionStarted(sessionId, cwd) {
    if (!hasCaptureConfig || !sessionId || startedSessions.has(sessionId)) {
      return;
    }
    rememberBounded(startedSessions, sessionId);
    const payload = JSON.stringify({
      sessionID: sessionId,
      cwd,
      event: "session_start",
    });
    await cfg.runCommand(
      cfg.rsiaBin,
      captureArgsWithNotice("start"),
      payload,
      cfg.captureTimeoutMs,
    );
  }

  async function runSessionRecall(sessionId, prompt, cwd, hostModel) {
    if (!hasRecallConfig || !sessionId) {
      return "";
    }
    await ensureSessionStarted(sessionId, cwd);
    const hasPrompt = typeof prompt === "string" && prompt.length > 0;
    const hookInput = JSON.stringify({
      schema: "rsia.hook_input.v1",
      session_id: sessionId,
      prompt: hasPrompt ? prompt : "",
      event: hasPrompt ? "user_prompt" : "session_start",
      cwd,
      host_model: hostModel,
      host_version: cfg.hostVersion,
    });
    const res = await cfg.runCommand(
      cfg.rsiaBin,
      recallArgs(cfg),
      hookInput,
      cfg.recallTimeoutMs,
    );
    if (res.code === 0 && typeof res.stdout === "string" && res.stdout.length > 0) {
      return res.stdout;
    }
    return "";
  }

  async function handleSessionIdle(sessionId, cwd) {
    if (!sessionId) {
      return;
    }
    turnRecallBySession.delete(sessionId);
    if (!hasCaptureConfig) {
      return;
    }
    const payload = JSON.stringify({
      sessionID: sessionId,
      cwd,
      event: "session.idle",
    });
    await cfg.runCommand(
      cfg.rsiaBin,
      captureArgsWithNotice("flush"),
      payload,
      cfg.captureTimeoutMs,
    );
  }

  async function handleSessionCompacted(sessionId, cwd, hostModel) {
    if (!hasRecallConfig || !sessionId) {
      return;
    }
    const hookInput = JSON.stringify({
      schema: "rsia.hook_input.v1",
      session_id: sessionId,
      prompt: "",
      event: "post_compact",
      cwd,
      host_model: hostModel,
      host_version: cfg.hostVersion,
    });
    await cfg.runCommand(
      cfg.rsiaBin,
      recallArgs(cfg),
      hookInput,
      cfg.recallTimeoutMs,
    );
  }

  return {
    "chat.message": async (input, output) => {
      try {
        const sessionId =
          (typeof input?.sessionID === "string" && input.sessionID) ||
          (typeof output?.message?.sessionID === "string" && output.message.sessionID) ||
          "";
        if (!sessionId) {
          return;
        }
        const prompt = extractPromptFromMessage(input, output);
        const hostModel = formatModel(input?.model ?? output?.message?.model);
        const cwd = defaultCwd;
        rememberBounded(sessionMeta, sessionId, { cwd, hostModel });
        const recalled = await runSessionRecall(sessionId, prompt, cwd, hostModel);
        rememberBounded(turnRecallBySession, sessionId, recalled);
      } catch {
        // Fail open so host session continues unimpeded.
      }
    },

    "experimental.chat.system.transform": async (input, output) => {
      try {
        if (!output || !Array.isArray(output.system)) {
          return;
        }
        const sessionId = typeof input?.sessionID === "string" ? input.sessionID : "";
        if (!sessionId) {
          return;
        }
        let recalled = "";
        if (turnRecallBySession.has(sessionId)) {
          recalled = turnRecallBySession.get(sessionId) || "";
        } else {
          const meta = sessionMeta.get(sessionId) || {
            cwd: defaultCwd,
            hostModel: formatModel(input?.model),
          };
          recalled = await runSessionRecall(sessionId, "", meta.cwd, meta.hostModel);
          rememberBounded(turnRecallBySession, sessionId, recalled);
        }
        if (recalled.length > 0) {
          // OpenCode V1 requires in-place mutation of output.system.
          output.system.push(recalled);
        }
      } catch {
        // Fail open; bridge evo_prepare remains available as fallback (plan2:D-96).
      }
    },

    "tool.execute.after": async (input, output) => {
      try {
        if (!hasCaptureConfig) {
          return;
        }
        const sessionId = typeof input?.sessionID === "string" ? input.sessionID : "";
        const tool = typeof input?.tool === "string" ? input.tool : "";
        const callId = typeof input?.callID === "string" ? input.callID : "";
        if (!sessionId || !tool || !callId) {
          return;
        }
        const meta = sessionMeta.get(sessionId) || { cwd: defaultCwd, hostModel: null };
        await ensureSessionStarted(sessionId, meta.cwd);
        const payload = JSON.stringify({
          sessionID: sessionId,
          cwd: meta.cwd,
          tool,
          callID: callId,
          args: input?.args && typeof input.args === "object" ? input.args : {},
          title: typeof output?.title === "string" ? output.title : "",
          output: typeof output?.output === "string" ? output.output : "",
          metadata:
            output?.metadata && typeof output.metadata === "object" ? output.metadata : {},
          ...(typeof output?.error === "string" ? { error: output.error } : {}),
          ...(typeof output?.isError === "boolean" ? { isError: output.isError } : {}),
        });
        await cfg.runCommand(
          cfg.rsiaBin,
          captureArgsWithNotice("event"),
          payload,
          cfg.captureTimeoutMs,
        );
      } catch {
        // Never disrupt host tool loop.
      }
    },

    event: async ({ event } = {}) => {
      try {
        const type = event?.type;
        const rawSessionId =
          event?.properties?.sessionID ||
          event?.properties?.info?.id ||
          event?.sessionID ||
          "";
        const sessionId = typeof rawSessionId === "string" ? rawSessionId : "";
        if (!sessionId) {
          return;
        }
        const meta = sessionMeta.get(sessionId) || { cwd: defaultCwd, hostModel: null };
        if (type === "session.idle") {
          await handleSessionIdle(sessionId, meta.cwd);
        } else if (type === "session.compacted") {
          await handleSessionCompacted(sessionId, meta.cwd, meta.hostModel);
        }
      } catch {
        // Fail open.
      }
    },

    "session.idle": async (input = {}) => {
      try {
        const sessionId = typeof input?.sessionID === "string" ? input.sessionID : "";
        if (!sessionId) {
          return;
        }
        const meta = sessionMeta.get(sessionId) || { cwd: defaultCwd, hostModel: null };
        await handleSessionIdle(sessionId, meta.cwd);
      } catch {
        // Fail open.
      }
    },
  };
}

/**
 * Default OpenCode V1 Plugin entrypoint matching `export const RsiaOpenCodePlugin: Plugin`.
 */
export async function RsiaOpenCodePlugin(pluginCtx) {
  return createRsiaOpenCodePlugin(pluginCtx);
}

export default RsiaOpenCodePlugin;
