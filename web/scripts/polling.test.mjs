import ts from "typescript";

import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
function moduleFor(name, globals = {}) {
  const output = ts.transpileModule(fs.readFileSync(path.join(web, "src/lib", `${name}.ts`), "utf8"), {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, ...globals });
  return exports;
}
function setup(hidden = false) {
  let sequence = 0;
  const timers = new Map();
  const listeners = new Set();
  const document = {
    visibilityState: hidden ? "hidden" : "visible",
    addEventListener: (_, callback) => listeners.add(callback),
    removeEventListener: (_, callback) => listeners.delete(callback),
  };
  const { setVisibleInterval } = moduleFor("polling", {
    document,
    setTimeout: (callback) => {
      const id = ++sequence;
      timers.set(id, callback);
      return id;
    },
    clearTimeout: (id) => timers.delete(id),
  });
  return {
    setVisibleInterval,
    timers,
    listeners,
    visibility(hidden) {
      document.visibilityState = hidden ? "hidden" : "visible";
      for (const callback of listeners) callback();
    },
    tick() {
      const entries = [...timers];
      timers.clear();
      for (const [, callback] of entries) callback();
    },
  };
}
async function settle() {
  for (let i = 0; i < 8; i++) await Promise.resolve();
}
test("hidden tabs make no scheduled requests; returning refreshes immediately and cleanup stops work", async () => {
  const s = setup(true);
  let calls = 0;
  const stop = s.setVisibleInterval(() => {
    calls++;
  }, 5000);
  s.tick();
  await settle();
  assert.equal(calls, 0);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 1);
  assert.equal(s.timers.size, 1);
  s.visibility(true);
  assert.equal(s.timers.size, 0);
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  stop();
  s.tick();
  s.visibility(false);
  await settle();
  assert.equal(calls, 2);
  assert.equal(s.listeners.size, 0);
  assert.equal(s.timers.size, 0);
});
test("a slow poll cannot overlap on timer or visibility changes; dispose while running cannot revive it", async () => {
  const s = setup();
  let calls = 0;
  let release;
  const stop = s.setVisibleInterval(() => {
    calls++;
    return new Promise((resolve) => {
      release = resolve;
    });
  }, 2000);
  s.tick();
  assert.equal(calls, 1);
  s.visibility(true);
  s.visibility(false);
  s.tick();
  assert.equal(calls, 1);
  release();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  assert.equal(calls, 2);
  stop();
  release();
  await settle();
  assert.equal(s.timers.size, 0);
});
test("a failed background refresh retries on the next interval", async () => {
  const s = setup();
  let calls = 0;
  const stop = s.setVisibleInterval(async () => {
    if (++calls === 1) throw Error("temporary");
  }, 1000);
  s.tick();
  await settle();
  assert.equal(s.timers.size, 1);
  s.tick();
  await settle();
  assert.equal(calls, 2);
  stop();
});

// Run the page's real effect with deferred backend responses. This checks the
// integration: a correct scheduler alone cannot wait for a discarded Promise.
function trafficEffect(globals) {
  const source = fs.readFileSync(path.join(web, "src/app/(main)/function/traffic/page.tsx"), "utf8");
  const file = ts.createSourceFile("page.tsx", source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const matches = [];
  const visit = (node) => {
    if (ts.isCallExpression(node) && node.expression.getText(file) === "React.useEffect") {
      const effect = node.arguments[0];
      if (/\.traffic\(/.test(effect.getText(file))) matches.push(effect);
    }
    ts.forEachChild(node, visit);
  };
  visit(file);
  assert.equal(matches.length, 1, "locate the traffic-loading effect");
  const output = ts.transpileModule(`exports.mount = ${matches[0].getText(file)}`, {
    compilerOptions: { target: ts.ScriptTarget.ES2022 },
  }).outputText;
  const exports = {};
  vm.runInNewContext(output, { exports, ...globals });
  return exports.mount;
}

test("traffic polling waits for both snapshots and ignores responses after cleanup", async () => {
  const scheduler = setup();
  const traffic = [],
    hosts = [],
    updates = [];
  const mount = trafficEffect({
    page: 0,
    size: 50,
    applied: {},
    filters: {},
    sort: {},
    since: "",
    until: "",
    companyId: 1,
    dispatch: (action) => updates.push(action),
    setVisibleInterval: scheduler.setVisibleInterval,
    api: {
      traffic: () => new Promise((resolve) => traffic.push(resolve)),
      trafficHosts: () => new Promise((resolve) => hosts.push(resolve)),
    },
  });
  const cleanup = mount();
  assert.equal(traffic.length, 1);
  scheduler.tick();
  scheduler.visibility(true);
  scheduler.visibility(false);
  assert.equal(traffic.length, 1, "the immediate request must also block a poll");
  traffic[0]({ exchanges: [] });
  await settle();
  scheduler.tick();
  assert.equal(hosts.length, 1, "the slower host list still holds the poll");
  hosts[0]({ hosts: [] });
  await settle();
  scheduler.tick();
  assert.equal(traffic.length, 2);
  assert.equal(hosts.length, 2);
  cleanup();
  traffic[1]({ exchanges: [] });
  hosts[1]({ hosts: [] });
  await settle();
  assert.equal(updates.length, 2, "cleanup suppresses both late responses");
  assert.equal(scheduler.timers.size, 0);
  assert.equal(scheduler.listeners.size, 0);
});
