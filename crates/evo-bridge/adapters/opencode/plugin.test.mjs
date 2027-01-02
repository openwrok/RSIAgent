import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { classifyOpenCodeTool, createRsiaOpenCodePlugin } from "./plugin.mjs";

test("classifyOpenCodeTool maps documented V1 tools deterministically", () => {
  assert.equal(classifyOpenCodeTool("bash"), "exec");
  assert.equal(classifyOpenCodeTool("edit"), "edit");
  assert.equal(classifyOpenCodeTool("write"), "edit");
  assert.equal(classifyOpenCodeTool("patch"), "edit");
  assert.equal(classifyOpenCodeTool("multiedit"), "edit");
  assert.equal(classifyOpenCodeTool("read"), "read");
  assert.equal(classifyOpenCodeTool("grep"), "search");
  assert.equal(classifyOpenCodeTool("glob"), "search");
  assert.equal(classifyOpenCodeTool("list"), "search");
  assert.equal(classifyOpenCodeTool("webfetch"), "other");
  assert.equal(classifyOpenCodeTool("custom_tool"), "other");
});

test("OpenCode V1 plugin runs capture --phase start once before first recall, mutates output.system in-place, captures tool.execute.after, and flushes on session.idle", async () => {
  const calls = [];
  const recalledText =
    '<rsia_memory_context watermark="rsia-derived:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef">\nfix: run cargo test\n</rsia_memory_context>';

  const hooks = createRsiaOpenCodePlugin(
    { worktree: "/tmp/repo-opencode" },
    {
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
    },
  );

  // 1. chat.message triggers one-time capture --phase start BEFORE recall
  await hooks["chat.message"](
    {
      sessionID: "oc-sess-1",
      model: { providerID: "provider-a", modelID: "model-fixture-v1" },
    },
    {
      message: { sessionID: "oc-sess-1" },
      parts: [{ type: "text", text: "Fix the failing unit test" }],
    },
  );

  assert.equal(calls.length, 2);
  assert.equal(calls[0].timeoutMs, 9500);
  assert.equal(calls[1].timeoutMs, 2500);
  assert.deepEqual(calls[0].args.slice(0, 5), [
    "capture",
    "--tool",
    "opencode",
    "--phase",
    "start",
  ]);
  assert.equal(calls[0].stdin.sessionID, "oc-sess-1");
  assert.deepEqual(calls[1].args.slice(0, 5), [
    "recall",
    "--tool",
    "opencode",
    "--part",
    "all",
  ]);
  assert.equal(calls[1].stdin.schema, "rsia.hook_input.v1");
  assert.equal(calls[1].stdin.event, "user_prompt");
  assert.equal(calls[1].stdin.prompt, "Fix the failing unit test");
  assert.equal(calls[1].stdin.host_model, "provider-a/model-fixture-v1");

  // 2. experimental.chat.system.transform mutates the SAME array reference in-place
  const systemArray = ["Base system prompt."];
  const output = { system: systemArray };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-1" }, output);
  assert.strictEqual(
    output.system,
    systemArray,
    "output.system must be mutated in-place, never reassigned",
  );
  assert.equal(output.system.length, 2);
  assert.equal(output.system[1], recalledText);

  // 3. Second chat.message in the same session does NOT re-run capture --phase start
  await hooks["chat.message"](
    { sessionID: "oc-sess-1" },
    { parts: [{ type: "text", text: "Follow-up prompt" }] },
  );
  assert.equal(
    calls.filter((c) => c.args[0] === "capture" && c.args[4] === "start").length,
    1,
    "capture --phase start must execute only once per session",
  );

  // 4. tool.execute.after forwards structured payload to capture --phase event
  await hooks["tool.execute.after"](
    {
      tool: "bash",
      sessionID: "oc-sess-1",
      callID: "call-1",
      args: { command: "cargo test" },
    },
    {
      title: "Run cargo test",
      output: "test result: FAILED",
      metadata: { exit: 101 },
    },
  );
  const eventCall = calls.at(-1);
  assert.deepEqual(eventCall.args.slice(0, 5), [
    "capture",
    "--tool",
    "opencode",
    "--phase",
    "event",
  ]);
  assert.equal(eventCall.stdin.tool, "bash");
  assert.equal(eventCall.stdin.metadata.exit, 101);

  // 5. event session.idle triggers capture --phase flush
  await hooks.event({
    event: { type: "session.idle", properties: { sessionID: "oc-sess-1" } },
  });
  const flushCall = calls.at(-1);
  assert.deepEqual(flushCall.args.slice(0, 5), [
    "capture",
    "--tool",
    "opencode",
    "--phase",
    "flush",
  ]);
  assert.equal(flushCall.stdin.sessionID, "oc-sess-1");

  // 6. event session.compacted triggers offline recall post_compact
  await hooks.event({
    event: { type: "session.compacted", properties: { sessionID: "oc-sess-1" } },
  });
  const compactCall = calls.at(-1);
  assert.equal(compactCall.args[0], "recall");
  assert.equal(compactCall.stdin.event, "post_compact");
});

test("OpenCode V1 plugin fails open when recall returns non-zero or empty output", async () => {
  const hooks = createRsiaOpenCodePlugin(
    { worktree: "/tmp/repo-opencode" },
    {
      endpoint: "http://127.0.0.1:7788",
      agentTokenFile: "/tmp/agent.tok",
      stateDir: "/tmp/state",
      runCommand: async () => ({ code: 1, stdout: "", stderr: "serve_unreachable" }),
    },
  );

  await hooks["chat.message"](
    { sessionID: "oc-sess-fail" },
    { parts: [{ type: "text", text: "Hello" }] },
  );
  const systemArray = ["Base"];
  const output = { system: systemArray };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-fail" }, output);
  assert.strictEqual(output.system, systemArray);
  assert.deepEqual(output.system, ["Base"]);
});

test("OpenCode V1 plugin caches recalled context per session across model calls in the same turn and never leaks across missing sessionID", async () => {
  const recallCalls = [];
  const hooks = createRsiaOpenCodePlugin(
    { worktree: "/tmp/repo-opencode" },
    {
      endpoint: "http://127.0.0.1:7788",
      agentTokenFile: "/tmp/agent.tok",
      stateDir: "/tmp/state",
      runCommand: async (_bin, args, stdin, timeoutMs) => {
        const parsed = JSON.parse(stdin);
        if (args[0] === "recall") {
          recallCalls.push({ sessionId: parsed.session_id, prompt: parsed.prompt, timeoutMs });
          if (parsed.session_id === "oc-sess-empty") {
            return { code: 0, stdout: "", stderr: "" };
          }
          return { code: 0, stdout: `CTX:${parsed.session_id}:${parsed.prompt}`, stderr: "" };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    },
  );

  // Session A runs chat.message once, then 3 model calls in the same turn.
  await hooks["chat.message"](
    { sessionID: "oc-sess-a" },
    { parts: [{ type: "text", text: "Prompt A1" }] },
  );
  assert.equal(recallCalls.length, 1);

  for (let i = 0; i < 3; i += 1) {
    const outA = { system: ["Base A"] };
    await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-a" }, outA);
    assert.deepEqual(outA.system, ["Base A", "CTX:oc-sess-a:Prompt A1"]);
  }
  assert.equal(
    recallCalls.length,
    1,
    "subsequent model calls in the same turn must reuse cached recall without repeating prepare",
  );

  // Missing or empty sessionID must NEVER inherit Session A's cached context or invoke recall.
  const outMissing = { system: ["Base Missing"] };
  await hooks["experimental.chat.system.transform"]({}, outMissing);
  assert.deepEqual(outMissing.system, ["Base Missing"]);
  const outEmptyId = { system: ["Base EmptyId"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "" }, outEmptyId);
  assert.deepEqual(outEmptyId.system, ["Base EmptyId"]);
  assert.equal(recallCalls.length, 1);

  // Concurrent Session B stays isolated from Session A.
  await hooks["chat.message"](
    { sessionID: "oc-sess-b" },
    { parts: [{ type: "text", text: "Prompt B1" }] },
  );
  assert.equal(recallCalls.length, 2);
  const outB = { system: ["Base B"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-b" }, outB);
  assert.deepEqual(outB.system, ["Base B", "CTX:oc-sess-b:Prompt B1"]);
  const outAStill = { system: ["Base A"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-a" }, outAStill);
  assert.deepEqual(outAStill.system, ["Base A", "CTX:oc-sess-a:Prompt A1"]);
  assert.equal(recallCalls.length, 2);

  // Empty recall result is also cached for the turn so follow-up calls do not re-recall.
  await hooks["chat.message"](
    { sessionID: "oc-sess-empty" },
    { parts: [{ type: "text", text: "Empty turn" }] },
  );
  assert.equal(recallCalls.length, 3);
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-empty" }, { system: [] });
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-empty" }, { system: [] });
  assert.equal(recallCalls.length, 3);

  // session.idle clears Session A's turn cache; next turn without chat.message recalls once and caches.
  await hooks.event({
    event: { type: "session.idle", properties: { sessionID: "oc-sess-a" } },
  });
  const outANext1 = { system: ["Base A2"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-a" }, outANext1);
  assert.deepEqual(outANext1.system, ["Base A2", "CTX:oc-sess-a:"]);
  const outANext2 = { system: ["Base A2"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-a" }, outANext2);
  assert.deepEqual(outANext2.system, ["Base A2", "CTX:oc-sess-a:"]);
  assert.equal(recallCalls.length, 4);
});

test("OpenCode V1 plugin omits --scope on capture when multiple scopes are configured and warns once on stderr", async () => {
  const calls = [];
  const stderrLines = [];
  const scope1 = "proj:00000000000000000000000000000000";
  const scope2 = "team:alpha";
  const hooks = createRsiaOpenCodePlugin(
    { worktree: "/tmp/repo-opencode" },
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

  await hooks["chat.message"](
    { sessionID: "oc-multi" },
    { parts: [{ type: "text", text: "Multi-scope turn" }] },
  );
  await hooks["tool.execute.after"](
    { tool: "bash", sessionID: "oc-multi", callID: "c1", args: { command: "true" } },
    { title: "ok", output: "ok", metadata: { exit: 0 } },
  );
  await hooks.event({
    event: { type: "session.idle", properties: { sessionID: "oc-multi" } },
  });

  const recallCall = calls.find((c) => c.args[0] === "recall");
  assert.ok(recallCall, "expected recall call");
  const recallScopeValues = [];
  for (let i = 0; i < recallCall.args.length; i += 1) {
    if (recallCall.args[i] === "--scope") {
      recallScopeValues.push(recallCall.args[i + 1]);
    }
  }
  assert.deepEqual(recallScopeValues, [scope1, scope2]);

  const captureCalls = calls.filter((c) => c.args[0] === "capture");
  assert.equal(captureCalls.length, 3, "expected start, event, and flush capture calls");
  for (const cap of captureCalls) {
    assert.ok(
      !cap.args.includes("--scope"),
      `capture with multiple scopes must omit --scope (never pick first): ${cap.args.join(" ")}`,
    );
  }
  assert.equal(
    stderrLines.length,
    1,
    `multi-scope capture fallback must emit exactly one stderr warning: ${JSON.stringify(stderrLines)}`,
  );
  assert.match(stderrLines[0], /multiple --scope/i);
});

test("OpenCode V1 plugin enforces subprocess timeout on hung child via defaultExecRunner", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rsia-oc-timeout-"));
  const sleeper = path.join(dir, "sleep-fake-rsia.sh");
  fs.writeFileSync(
    sleeper,
    "#!/bin/sh\nif [ -x /bin/sleep ]; then exec /bin/sleep 10; else exec /usr/bin/sleep 10; fi\n",
    { mode: 0o700 },
  );
  try {
    const hooks = createRsiaOpenCodePlugin(
      { worktree: dir },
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
    await hooks["chat.message"](
      { sessionID: "oc-timeout" },
      { parts: [{ type: "text", text: "Trigger hung child" }] },
    );
    const elapsedMs = Date.now() - t0;
    assert.ok(
      elapsedMs < 3000,
      `hung subprocess must time out promptly instead of waiting 10s (elapsed=${elapsedMs}ms)`,
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("OpenCode V1 plugin refreshes recall on every new chat.message turn in the same session and ignores events missing sessionID", async () => {
  const recallCalls = [];
  const captureFlushCalls = [];

  const hooks = createRsiaOpenCodePlugin(
    { worktree: "/tmp/repo-opencode" },
    {
      endpoint: "http://127.0.0.1:7788",
      agentTokenFile: "/tmp/agent.tok",
      hostTokenFile: "/tmp/host.tok",
      stateDir: "/tmp/state",
      runCommand: async (_bin, args, stdin) => {
        const parsed = JSON.parse(stdin);
        if (args[0] === "recall") {
          recallCalls.push({
            sessionId: parsed.session_id,
            event: parsed.event,
            prompt: parsed.prompt,
          });
          if (parsed.prompt === "Turn 3 empty") {
            return { code: 0, stdout: "", stderr: "" };
          }
          return {
            code: 0,
            stdout: `CTX:${parsed.session_id}:${parsed.prompt}:#${recallCalls.length}`,
            stderr: "",
          };
        }
        if (args[0] === "capture" && args[4] === "flush") {
          captureFlushCalls.push({ sessionId: parsed.sessionID, event: parsed.event });
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    },
  );

  // Turn 1: chat.message triggers recall #1; multiple system.transform calls reuse #1.
  await hooks["chat.message"](
    { sessionID: "oc-sess-turns" },
    { parts: [{ type: "text", text: "Turn 1" }] },
  );
  assert.equal(recallCalls.length, 1);
  assert.equal(recallCalls[0].prompt, "Turn 1");
  for (let i = 0; i < 2; i += 1) {
    const out = { system: ["Base"] };
    await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-turns" }, out);
    assert.deepEqual(out.system, ["Base", "CTX:oc-sess-turns:Turn 1:#1"]);
  }
  assert.equal(recallCalls.length, 1);

  // Turn 2 (same session, without intermediate session.idle): MUST re-recall and replace turn cache.
  await hooks["chat.message"](
    { sessionID: "oc-sess-turns" },
    { parts: [{ type: "text", text: "Turn 2" }] },
  );
  assert.equal(recallCalls.length, 2, "second turn in same session must invoke recall again");
  assert.equal(recallCalls[1].prompt, "Turn 2");
  for (let i = 0; i < 2; i += 1) {
    const out = { system: ["Base"] };
    await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-turns" }, out);
    assert.deepEqual(
      out.system,
      ["Base", "CTX:oc-sess-turns:Turn 2:#2"],
      "second turn must inject fresh recall rather than reusing previous turn text",
    );
  }
  assert.equal(recallCalls.length, 2);

  // Turn 3 (after event session.idle, returning empty recall): overwrites cache with "".
  await hooks.event({
    event: { type: "session.idle", properties: { sessionID: "oc-sess-turns" } },
  });
  assert.equal(captureFlushCalls.length, 1);
  await hooks["chat.message"](
    { sessionID: "oc-sess-turns" },
    { parts: [{ type: "text", text: "Turn 3 empty" }] },
  );
  assert.equal(recallCalls.length, 3);
  const outTurn3 = { system: ["Base"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-turns" }, outTurn3);
  assert.deepEqual(outTurn3.system, ["Base"]);
  assert.equal(recallCalls.length, 3);

  // Turn 4 (after direct session.idle): fresh recall #4 cached and reused.
  await hooks["session.idle"]({ sessionID: "oc-sess-turns" });
  assert.equal(captureFlushCalls.length, 2);
  await hooks["chat.message"](
    { sessionID: "oc-sess-turns" },
    { parts: [{ type: "text", text: "Turn 4" }] },
  );
  assert.equal(recallCalls.length, 4);
  const outTurn4 = { system: ["Base"] };
  await hooks["experimental.chat.system.transform"]({ sessionID: "oc-sess-turns" }, outTurn4);
  assert.deepEqual(outTurn4.system, ["Base", "CTX:oc-sess-turns:Turn 4:#4"]);
  assert.equal(recallCalls.length, 4);

  // Missing or empty sessionID on `event` (session.idle / session.compacted) and direct
  // `"session.idle"` MUST NOT fall back to the active session, flush it, compact it, or clear its cache.
  await hooks.event({ event: { type: "session.idle", properties: {} } });
  await hooks.event({ event: { type: "session.idle" } });
  await hooks.event({ event: { type: "session.compacted", properties: {} } });
  await hooks["session.idle"]({});
  await hooks["session.idle"]({ sessionID: "" });

  assert.equal(
    captureFlushCalls.length,
    2,
    "idle events without sessionID must never flush an active session",
  );
  assert.equal(
    recallCalls.length,
    4,
    "compacted events without sessionID must never run post_compact for an active session",
  );
  const outAfterMissingEvents = { system: ["Base"] };
  await hooks["experimental.chat.system.transform"](
    { sessionID: "oc-sess-turns" },
    outAfterMissingEvents,
  );
  assert.deepEqual(
    outAfterMissingEvents.system,
    ["Base", "CTX:oc-sess-turns:Turn 4:#4"],
    "missing-sessionID idle events must never clear an active session turn cache",
  );
  assert.equal(recallCalls.length, 4);
});
