import test from "node:test";
import assert from "node:assert/strict";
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
      runCommand: async (bin, args, stdin) => {
        calls.push({ bin, args, stdin: JSON.parse(stdin) });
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
