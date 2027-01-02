/**
 * RSIAgent pi Extension (@earendil-works/pi-coding-agent 1.11.0 contract)
 * References: plan2:P2-8, plan2:D-96, plan2:D-109, plan2:D-115, plan2:RV-77,
 *             plan2:UV-25, plan2:UV-32, plan2:A2-29
 *
 * Zero-dependency ESM module for Node 26.10.0.
 * Emits strict neutral `rsia.hook_input.v1` and `rsia.hook_event.v1` payloads
 * to `rsia recall --tool pi` and `rsia capture --tool pi` (without --phase).
 */

import { execFile } from "node:child_process";

const MAX_TRACKED_SESSIONS = 512;
const DEFAULT_RECALL_TIMEOUT_MS = 2500;
const DEFAULT_CAPTURE_TIMEOUT_MS = 9500;
const MULTI_SCOPE_CAPTURE_WARNING =
  "note: multiple --scope values configured; capture omits --scope and uses project-derived scope";

export const PI_TOOL_CLASS_MAP = Object.freeze({
  bash: "exec",
  read: "read",
  edit: "edit",
  write: "edit",
  grep: "search",
  find: "search",
  ls: "search",
});

/**
 * Maps a pi 1.11.0 tool name to the canonical RSIAgent tool_class.
 * @param {string} toolName
 * @returns {"exec"|"read"|"edit"|"search"|"other"}
 */
export function classifyPiTool(toolName) {
  if (typeof toolName !== "string") {
    return "other";
  }
  return PI_TOOL_CLASS_MAP[toolName] ?? "other";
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
    hostVersion: options.hostVersion || env.RSIA_PI_VERSION || "1.11.0",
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
    "pi",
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

function captureArgs(cfg) {
  const args = [
    "capture",
    "--tool",
    "pi",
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

function getSessionId(event, ctx) {
  if (typeof ctx?.sessionManager?.getSessionId === "function") {
    const id = ctx.sessionManager.getSessionId();
    if (typeof id === "string" && id.length > 0) {
      return id;
    }
  }
  if (typeof event?.sessionId === "string" && event.sessionId.length > 0) {
    return event.sessionId;
  }
  if (typeof event?.session_id === "string" && event.session_id.length > 0) {
    return event.session_id;
  }
  return "";
}

function getCwd(event, ctx) {
  if (typeof ctx?.cwd === "string" && ctx.cwd.startsWith("/")) {
    return ctx.cwd;
  }
  if (typeof event?.cwd === "string" && event.cwd.startsWith("/")) {
    return event.cwd;
  }
  return process.cwd();
}

function getHostModel(event, ctx) {
  const raw = ctx?.model?.id ?? ctx?.model ?? event?.model?.id ?? event?.model;
  if (typeof raw === "string" && raw.length > 0) {
    return raw.slice(0, 128);
  }
  return null;
}

function extractTextContent(content) {
  if (typeof content === "string") {
    return content;
  }
  if (Array.isArray(content)) {
    const parts = [];
    for (const block of content) {
      if (block && typeof block.text === "string") {
        parts.push(block.text);
      }
    }
    return parts.join("\n");
  }
  return "";
}

function rememberSession(set, id) {
  if (set.size >= MAX_TRACKED_SESSIONS && !set.has(id)) {
    const oldest = set.values().next().value;
    if (oldest !== undefined) {
      set.delete(oldest);
    }
  }
  set.add(id);
}

/**
 * Registers RSIAgent lifecycle handlers onto a pi 1.11.0 ExtensionAPI object.
 * @param {{ on: (event: string, handler: Function) => void }} pi
 * @param {object} [options]
 */
export function createRsiaPiExtension(pi, options = {}) {
  const cfg = resolveConfig(options);
  const startedSessions = new Set();
  let multiScopeCaptureWarned = false;
  const hasRecallConfig = Boolean(cfg.endpoint && cfg.agentTokenFile && cfg.stateDir);
  const hasCaptureConfig = Boolean(cfg.endpoint && cfg.hostTokenFile && cfg.stateDir);

  function captureArgsWithNotice() {
    if (cfg.scopes.length > 1 && !multiScopeCaptureWarned) {
      multiScopeCaptureWarned = true;
      try {
        cfg.writeStderr(MULTI_SCOPE_CAPTURE_WARNING);
      } catch {
        // Never block pi execution if stderr sink fails.
      }
    }
    return captureArgs(cfg);
  }

  async function ensureSessionStartEmitted(sessionId, cwd) {
    if (!hasCaptureConfig || !sessionId || startedSessions.has(sessionId)) {
      return;
    }
    rememberSession(startedSessions, sessionId);
    const startEvent = JSON.stringify({
      schema: "rsia.hook_event.v1",
      session_id: sessionId,
      event: "session_start",
      cwd,
    });
    await cfg.runCommand(
      cfg.rsiaBin,
      captureArgsWithNotice(),
      startEvent,
      cfg.captureTimeoutMs,
    );
  }

  pi.on("before_agent_start", async (event, ctx) => {
    try {
      const sessionId = getSessionId(event, ctx);
      const cwd = getCwd(event, ctx);
      if (!sessionId) {
        return undefined;
      }
      // Emit session_start once before the first recall of each session (plan2:RV-77).
      await ensureSessionStartEmitted(sessionId, cwd);
      if (!hasRecallConfig) {
        return undefined;
      }
      const prompt = typeof event?.prompt === "string" ? event.prompt : "";
      const hookInput = JSON.stringify({
        schema: "rsia.hook_input.v1",
        session_id: sessionId,
        prompt,
        event: prompt.length > 0 ? "user_prompt" : "session_start",
        cwd,
        host_model: getHostModel(event, ctx),
        host_version: cfg.hostVersion,
      });
      const res = await cfg.runCommand(
        cfg.rsiaBin,
        recallArgs(cfg),
        hookInput,
        cfg.recallTimeoutMs,
      );
      if (res.code === 0 && typeof res.stdout === "string" && res.stdout.length > 0) {
        const baseSystem = typeof event?.systemPrompt === "string" ? event.systemPrompt : "";
        return {
          systemPrompt: baseSystem.length > 0 ? `${baseSystem}\n${res.stdout}` : res.stdout,
        };
      }
    } catch {
      // Fail open so pi turns are never blocked.
    }
    return undefined;
  });

  pi.on("tool_result", async (event, ctx) => {
    try {
      if (!hasCaptureConfig) {
        return;
      }
      const sessionId = getSessionId(event, ctx);
      const cwd = getCwd(event, ctx);
      if (!sessionId || typeof event?.toolName !== "string" || typeof event?.toolCallId !== "string") {
        return;
      }
      await ensureSessionStartEmitted(sessionId, cwd);
      const toolClass = classifyPiTool(event.toolName);
      const inputObj = event?.input && typeof event.input === "object" ? event.input : {};
      const command = typeof inputObj.command === "string" ? inputObj.command : null;
      const path =
        typeof inputObj.path === "string"
          ? inputObj.path
          : typeof inputObj.file_path === "string"
            ? inputObj.file_path
            : null;
      const isError = Boolean(event?.isError);
      let exitCode = null;
      if (typeof event?.details?.exitCode === "number" && Number.isInteger(event.details.exitCode)) {
        exitCode = event.details.exitCode;
      } else if (toolClass === "exec" && !isError) {
        exitCode = 0;
      }
      const hookEvent = JSON.stringify({
        schema: "rsia.hook_event.v1",
        session_id: sessionId,
        event: "tool_result",
        cwd,
        payload: {
          tool_class: toolClass,
          call_id: event.toolCallId,
          command,
          path,
          outcome: isError ? "error" : "ok",
          exit_code: exitCode,
          content: extractTextContent(event?.content),
        },
      });
      await cfg.runCommand(
        cfg.rsiaBin,
        captureArgsWithNotice(),
        hookEvent,
        cfg.captureTimeoutMs,
      );
    } catch {
      // Never block tool_result pipeline.
    }
  });

  pi.on("session_compact", async (event, ctx) => {
    try {
      const sessionId = getSessionId(event, ctx);
      const cwd = getCwd(event, ctx);
      if (!sessionId) {
        return;
      }
      if (hasCaptureConfig) {
        const preCompact = JSON.stringify({
          schema: "rsia.hook_event.v1",
          session_id: sessionId,
          event: "pre_compact",
          cwd,
        });
        await cfg.runCommand(
          cfg.rsiaBin,
          captureArgsWithNotice(),
          preCompact,
          cfg.captureTimeoutMs,
        );
      }
      if (hasRecallConfig) {
        const postCompact = JSON.stringify({
          schema: "rsia.hook_input.v1",
          session_id: sessionId,
          prompt: "",
          event: "post_compact",
          cwd,
          host_model: getHostModel(event, ctx),
          host_version: cfg.hostVersion,
        });
        await cfg.runCommand(
          cfg.rsiaBin,
          recallArgs(cfg),
          postCompact,
          cfg.recallTimeoutMs,
        );
      }
    } catch {
      // Fail open.
    }
  });

  pi.on("session_shutdown", async (event, ctx) => {
    try {
      if (!hasCaptureConfig) {
        return;
      }
      const sessionId = getSessionId(event, ctx);
      const cwd = getCwd(event, ctx);
      if (!sessionId) {
        return;
      }
      const shutdownEvent = JSON.stringify({
        schema: "rsia.hook_event.v1",
        session_id: sessionId,
        event: "session_end",
        cwd,
      });
      await cfg.runCommand(
        cfg.rsiaBin,
        captureArgsWithNotice(),
        shutdownEvent,
        cfg.captureTimeoutMs,
      );
    } catch {
      // Fail open.
    }
  });
}

export default function rsiaPiExtension(pi) {
  createRsiaPiExtension(pi);
}
