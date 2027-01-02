import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { PI_TOOL_CLASS_MAP, classifyPiTool, createRsiaPiExtension } from "./extension.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

test("classifyPiTool agrees with tool-class-map.json for pi 1.11.0", () => {
  const mapDoc = JSON.parse(fs.readFileSync(path.join(HERE, "tool-class-map.json"), "utf8"));
  assert.equal(mapDoc.package, "@earendil-works/pi-coding-agent");
  assert.equal(mapDoc.version, "1.11.0");
  for (const [toolName, expectedClass] of Object.entries(mapDoc.mappings)) {
    assert.equal(classifyPiTool(toolName), expectedClass);
    assert.equal(PI_TOOL_CLASS_MAP[toolName], expectedClass);
  }
  assert.equal(classifyPiTool("custom_ext_tool"), "other");
});

test("pi extension emits one-time session_start before first before_agent_start, appends systemPrompt, translates tool_result/session_compact/session_shutdown", async () => {
  const handlers = new Map();
  const pi = {
    on(eventName, fn) {
      handlers.set(eventName, fn);
    },
  };
  const calls = [];
  const recalledText =
    '<rsia_memory_context watermark="rsia-derived:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">\nremember cargo test\n</rsia_memory_context>';

  createRsiaPiExtension(pi, {
    rsiaBin: "rsia",
    endpoint: "http://127.0.0.1:7788",
    agentTokenFile: "/tmp/agent.tok",
    hostTokenFile: "/tmp/host.tok",
    stateDir: "/tmp/state",
    bankId: "bank_main",
    scopes: ["proj:00000000000000000000000000000000"],
    runCommand: async (bin, args, stdin, timeoutMs) => {
      calls.push({ bin, args, stdin: JSON.parse(stdin), timeoutMs });
      if (args[0] === "recall") {
        return { code: 0, stdout: recalledText, stderr: "" };
      }
      return { code: 0, stdout: "", stderr: "" };
    },
  });

  assert.deepEqual(
    [...handlers.keys()].sort(),
    ["before_agent_start", "session_compact", "session_shutdown", "tool_result"],
  );

  const ctx = {
    cwd: "/tmp/repo-pi",
    model: { id: "model-fixture-v1" },
    sessionManager: {
      getSessionId: () => "pi-sess-1",
    },
  };

  // 1. First before_agent_start emits session_start BEFORE recall
  const updated = await handlers.get("before_agent_start")(
    { prompt: "Fix build failure", systemPrompt: "Base pi system prompt." },
    ctx,
  );
  assert.equal(calls.length, 2);
  assert.equal(calls[0].timeoutMs, 9500);
  assert.equal(calls[1].timeoutMs, 2500);
  assert.deepEqual(calls[0].args.slice(0, 3), ["capture", "--tool", "pi"]);
  assert.ok(!calls[0].args.includes("--phase"), "pi capture omits --phase");
  assert.equal(calls[0].stdin.schema, "rsia.hook_event.v1");
  assert.equal(calls[0].stdin.event, "session_start");
  assert.equal(calls[0].stdin.session_id, "pi-sess-1");

  assert.deepEqual(calls[1].args.slice(0, 5), ["recall", "--tool", "pi", "--part", "all"]);
  assert.equal(calls[1].stdin.schema, "rsia.hook_input.v1");
  assert.equal(calls[1].stdin.event, "user_prompt");
  assert.equal(calls[1].stdin.prompt, "Fix build failure");
  assert.equal(calls[1].stdin.host_model, "model-fixture-v1");
  assert.equal(updated.systemPrompt, `Base pi system prompt.\n${recalledText}`);

  // 2. Second before_agent_start in same session does NOT re-emit session_start
  await handlers.get("before_agent_start")(
    { prompt: "Second prompt", systemPrompt: "Base." },
    ctx,
  );
  assert.equal(
    calls.filter((c) => c.args[0] === "capture" && c.stdin.event === "session_start").length,
    1,
    "session_start must be emitted only once per session",
  );

  // 3. tool_result translates into strict rsia.hook_event.v1
  await handlers.get("tool_result")(
    {
      toolName: "bash",
      toolCallId: "pi-call-1",
      input: { command: "cargo test" },
      content: [{ type: "text", text: "error[E0308]: mismatched types" }],
      details: { exitCode: 101 },
      isError: true,
    },
    ctx,
  );
  const trCall = calls.at(-1);
  assert.equal(trCall.stdin.schema, "rsia.hook_event.v1");
  assert.equal(trCall.stdin.event, "tool_result");
  assert.deepEqual(trCall.stdin.payload, {
    tool_class: "exec",
    call_id: "pi-call-1",
    command: "cargo test",
    path: null,
    outcome: "error",
    exit_code: 101,
    content: "error[E0308]: mismatched types",
  });

  // 4. session_compact emits pre_compact to capture AND post_compact to recall
  await handlers.get("session_compact")({ reason: "threshold" }, ctx);
  const preCompact = calls.at(-2);
  const postCompact = calls.at(-1);
  assert.equal(preCompact.args[0], "capture");
  assert.equal(preCompact.stdin.event, "pre_compact");
  assert.equal(postCompact.args[0], "recall");
  assert.equal(postCompact.stdin.event, "post_compact");

  // 5. session_shutdown emits session_end to capture
  await handlers.get("session_shutdown")({}, ctx);
  const endCall = calls.at(-1);
  assert.equal(endCall.args[0], "capture");
  assert.equal(endCall.stdin.event, "session_end");
});

test("pi extension fails open when recall returns empty or fails", async () => {
  const handlers = new Map();
  createRsiaPiExtension(
    { on: (n, f) => handlers.set(n, f) },
    {
      endpoint: "http://127.0.0.1:7788",
      agentTokenFile: "/tmp/agent.tok",
      stateDir: "/tmp/state",
      runCommand: async () => ({ code: 0, stdout: "", stderr: "" }),
    },
  );
  const res = await handlers.get("before_agent_start")(
    { prompt: "Hi", systemPrompt: "Base" },
    { cwd: "/tmp/repo-pi", sessionManager: { getSessionId: () => "pi-empty" } },
  );
  assert.equal(res, undefined);
});

test("pi extension records null exit_code (never 0) for failed bash without details.exitCode", async () => {
  const handlers = new Map();
  const calls = [];
  createRsiaPiExtension(
    { on: (n, f) => handlers.set(n, f) },
    {
      endpoint: "http://127.0.0.1:7788",
      agentTokenFile: "/tmp/agent.tok",
      hostTokenFile: "/tmp/host.tok",
      stateDir: "/tmp/state",
      runCommand: async (_bin, args, stdin) => {
        calls.push({ args, stdin: JSON.parse(stdin) });
        return { code: 0, stdout: "", stderr: "" };
      },
    },
  );
  const ctx = { cwd: "/tmp/repo-pi", sessionManager: { getSessionId: () => "pi-fail-no-code" } };
  await handlers.get("tool_result")(
    {
      toolName: "bash",
      toolCallId: "pi-bash-err-no-code",
      input: { command: "cargo test" },
      content: [{ type: "text", text: "command aborted" }],
      details: {},
      isError: true,
    },
    ctx,
  );
  const tr = calls.find((c) => c.stdin.event === "tool_result");
  assert.ok(tr, "expected tool_result capture");
  assert.equal(tr.stdin.payload.tool_class, "exec");
  assert.equal(tr.stdin.payload.outcome, "error");
  assert.equal(
    tr.stdin.payload.exit_code,
    null,
    "failed bash without details.exitCode must never default to exit_code 0",
  );
});

test("pi extension omits --scope on capture when multiple scopes are configured and warns once on stderr", async () => {
  const handlers = new Map();
  const calls = [];
  const stderrLines = [];
  const scope1 = "proj:00000000000000000000000000000000";
  const scope2 = "team:alpha";
  createRsiaPiExtension(
    { on: (n, f) => handlers.set(n, f) },
    {
      endpoint: "http://127.0.0.1:7788",
      agentTokenFile: "/tmp/agent.tok",
      hostTokenFile: "/tmp/host.tok",
      stateDir: "/tmp/state",
      scopes: [scope1, scope2],
      writeStderr: (line) => stderrLines.push(line),
      runCommand: async (_bin, args, stdin) => {
        calls.push({ args, stdin: JSON.parse(stdin) });
        return { code: 0, stdout: "", stderr: "" };
      },
    },
  );
  const ctx = { cwd: "/tmp/repo-pi", sessionManager: { getSessionId: () => "pi-multi" } };
  await handlers.get("before_agent_start")({ prompt: "Check", systemPrompt: "Base" }, ctx);
  await handlers.get("tool_result")(
    {
      toolName: "bash",
      toolCallId: "c1",
      input: { command: "true" },
      content: "ok",
      details: { exitCode: 0 },
      isError: false,
    },
    ctx,
  );
  await handlers.get("session_shutdown")({}, ctx);

  const recallCall = calls.find((c) => c.args[0] === "recall");
  assert.ok(recallCall);
  const recallScopeValues = [];
  for (let i = 0; i < recallCall.args.length; i += 1) {
    if (recallCall.args[i] === "--scope") {
      recallScopeValues.push(recallCall.args[i + 1]);
    }
  }
  assert.deepEqual(recallScopeValues, [scope1, scope2]);

  const captureCalls = calls.filter((c) => c.args[0] === "capture");
  assert.equal(captureCalls.length, 3);
  for (const cap of captureCalls) {
    assert.ok(
      !cap.args.includes("--scope"),
      `pi capture with multiple scopes must omit --scope: ${cap.args.join(" ")}`,
    );
  }
  assert.equal(
    stderrLines.length,
    1,
    `multi-scope capture fallback must emit exactly one stderr warning: ${JSON.stringify(stderrLines)}`,
  );
  assert.match(stderrLines[0], /multiple --scope/i);
});

test("pi extension enforces subprocess timeout on hung child via defaultExecRunner", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rsia-pi-timeout-"));
  const sleeper = path.join(dir, "sleep-fake-rsia.sh");
  fs.writeFileSync(
    sleeper,
    "#!/bin/sh\nif [ -x /bin/sleep ]; then exec /bin/sleep 10; else exec /usr/bin/sleep 10; fi\n",
    { mode: 0o700 },
  );
  try {
    const handlers = new Map();
    createRsiaPiExtension(
      { on: (n, f) => handlers.set(n, f) },
      {
        rsiaBin: sleeper,
        endpoint: "http://127.0.0.1:7788",
        agentTokenFile: "/tmp/agent.tok",
        hostTokenFile: "/tmp/host.tok",
        stateDir: dir,
        recallTimeoutMs: 150,
        captureTimeoutMs: 150,
      },
    );
    const t0 = Date.now();
    const res = await handlers.get("before_agent_start")(
      { prompt: "Trigger hung child", systemPrompt: "Base" },
      { cwd: dir, sessionManager: { getSessionId: () => "pi-timeout" } },
    );
    const elapsedMs = Date.now() - t0;
    assert.equal(res, undefined);
    assert.ok(
      elapsedMs < 3000,
      `hung subprocess must time out promptly instead of waiting 10s (elapsed=${elapsedMs}ms)`,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
