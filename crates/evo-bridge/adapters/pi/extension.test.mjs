import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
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
    runCommand: async (bin, args, stdin) => {
      calls.push({ bin, args, stdin: JSON.parse(stdin) });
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
