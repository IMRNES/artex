import ts from "typescript";

import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { sep } from "node:path";
import { test } from "node:test";
import { setImmediate } from "node:timers/promises";
import vm from "node:vm";

const output = ts.transpileModule(readFileSync(new URL("../src/lib/auth.ts", import.meta.url), "utf8"), {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

test("HTTPS marks the session cookie Secure while local HTTP remains usable", () => {
  for (const protocol of ["https:", "http:"]) {
    const storage = new Map();
    const document = { cookie: "" };
    const exports = {};
    vm.runInNewContext(output, {
      exports,
      document,
      window: { location: { protocol } },
      localStorage: { setItem: (k, v) => storage.set(k, v) },
    });
    exports.auth.setToken("synthetic-session");
    assert.equal(storage.get("artex_token"), "synthetic-session");
    assert.equal(document.cookie.includes("; Secure"), protocol === "https:");
    assert.ok(document.cookie.includes("SameSite=Lax"));
  }
});

test("the route-guard cookie is a marker and never carries the session token", () => {
  const storage = new Map();
  const document = { cookie: "" };
  const exports = {};
  vm.runInNewContext(output, {
    exports,
    document,
    window: { location: { protocol: "https:" } },
    localStorage: { setItem: (k, v) => storage.set(k, v) },
  });
  exports.auth.setToken("synthetic.session.token");
  assert.equal(storage.get("artex_token"), "synthetic.session.token");
  assert.ok(document.cookie.startsWith("artex_token=1;"), document.cookie);
  assert.ok(!document.cookie.includes("synthetic"), document.cookie);
});

// --- one 401 / 403 handler for every API call (src/lib/api-fetch.ts) ---

const transpile = (file) =>
  ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    fileName: file,
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX },
  }).outputText;
const sources = {
  "@/lib/auth": output,
  "@/lib/api-fetch": transpile("../src/lib/api-fetch.ts"),
  "@/lib/chunked-upload": transpile("../src/lib/chunked-upload.ts"),
  "@/lib/api": transpile("../src/lib/api.ts"),
};

// browser loads the API client against a fake browser with a stored session.
// respond(url, init) returns { status, body } for each request.
function browser(respond, protocol = "https:") {
  const storage = new Map([["artex_token", "synthetic-session"]]);
  const window = { location: { protocol, href: "/tasks" } };
  const downloads = [];
  const revokedObjectURLs = [];
  const document = {
    cookie: "artex_token=1",
    body: {
      appendChild(link) {
        downloads.push(link);
      },
    },
    createElement(tag) {
      assert.equal(tag, "a");
      return {
        click() {
          this.clicked = true;
        },
        remove() {
          this.removed = true;
        },
      };
    },
  };
  const requests = [];
  const sseCalls = [];
  const loaded = {};
  const load = (name) => {
    if (!loaded[name]) {
      loaded[name] = {};
      vm.runInNewContext(sources[name], {
        exports: loaded[name],
        require,
        window,
        // Empty base keeps sseUrl same-origin; the test checks the constructor arguments.
        process: { env: { NEXT_PUBLIC_SSE_BASE: "" } },
        document,
        FormData,
        Headers,
        Response,
        XMLHttpRequest: class {
          upload = {};
          headers = {};
          open(method, url) {
            this.method = method;
            this.url = url;
          }
          setRequestHeader(name, value) {
            this.headers[name] = value;
          }
          send(body) {
            requests.push({ url: this.url, init: { method: this.method, headers: this.headers, body } });
            const { status, body: text = "" } = respond(this.url, requests.at(-1).init);
            if (status === "network") return this.onerror();
            if (status === "abort") return this.onabort();
            this.status = status;
            this.responseText = text;
            this.upload.onprogress({ lengthComputable: false });
            this.upload.onprogress({ lengthComputable: true, loaded: 3, total: 4 });
            this.onload();
          }
        },
        URLSearchParams,
        URL: class extends URL {
          static createObjectURL() {
            return "blob:fixture";
          }
          static revokeObjectURL(url) {
            revokedObjectURLs.push(url);
          }
        },
        localStorage: {
          getItem: (k) => storage.get(k) ?? null,
          setItem: (k, v) => storage.set(k, v),
          removeItem: (k) => storage.delete(k),
        },
        fetch: async (url, init) => {
          requests.push({ url, init });
          const { status, body = "" } = respond(url, init);
          return {
            status,
            ok: status >= 200 && status < 300,
            json: async () => JSON.parse(body),
            text: async () => body,
            blob: async () => body,
            headers: { get: () => null },
          };
        },
      });
    }
    return loaded[name];
  };
  function require(name) {
    if (name in sources) return load(name);
    if (name === "@/i18n") return { t: (key, vars) => key.replace(/\{(\w+)\}/g, (_, k) => String(vars?.[k])) };
    if (name === "@/lib/mock/enabled") return { MOCK: false };
    if (name === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected mock request") };
    if (name === "@/lib/sse")
      return {
        SSEStream: class {
          constructor(...args) {
            sseCalls.push(args);
          }
        },
      };
    throw new Error(`Unexpected import: ${name}`);
  }
  return {
    ...load("@/lib/auth"),
    ...load("@/lib/api-fetch"),
    ...load("@/lib/api"),
    sseCalls,
    storage,
    window,
    document,
    requests,
    downloads,
    revokedObjectURLs,
  };
}

test("clearSession drops the token and the cookie and goes to /login", () => {
  for (const protocol of ["https:", "http:"]) {
    const b = browser(() => assert.fail("no request expected"), protocol);
    b.clearSession();
    assert.equal(b.storage.has("artex_token"), false);
    assert.ok(b.document.cookie.startsWith("artex_token=;"), b.document.cookie);
    assert.ok(b.document.cookie.includes("max-age=0"));
    assert.ok(b.document.cookie.includes("SameSite=Lax"));
    assert.equal(b.document.cookie.includes("; Secure"), protocol === "https:");
    assert.equal(b.window.location.href, "/login");
  }
});

test("HAR export keeps the active company and other traffic filters", async () => {
  for (const company of [42, null, undefined]) {
    const b = browser(() => ({ status: 200, body: "fixture HAR" }));
    await b.api.trafficExportHAR({
      company,
      host: "api.example.test",
      method: "GET",
      since: "2026-06-01T08:00:00Z",
      until: "2026-06-01T09:00:00Z",
    });
    const url = new URL(b.requests[0].url, "https://console.test");
    assert.equal(url.pathname, "/api/traffic/export/har");
    assert.equal(url.searchParams.get("company"), company == null ? null : String(company));
    assert.equal(url.searchParams.get("host"), "api.example.test");
    assert.equal(url.searchParams.get("method"), "GET");
    assert.equal(url.searchParams.get("since"), "2026-06-01T08:00:00Z");
    assert.equal(url.searchParams.get("until"), "2026-06-01T09:00:00Z");
    assert.equal(b.downloads[0].download, "artex-traffic.har");
    assert.equal(b.downloads[0].clicked, true);
    assert.equal(b.downloads[0].removed, true);
    assert.deepEqual(b.revokedObjectURLs, ["blob:fixture"]);
  }
});

test("apiFetch sends the bearer token and keeps the caller's headers", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  const r = await b.apiFetch("/intercept/tool-config", {
    method: "PUT",
    headers: { "Content-Type": "application/json" },
  });
  assert.equal(r.status, 200);
  assert.equal(b.requests[0].url, "/api/intercept/tool-config");
  assert.equal(b.requests[0].init.method, "PUT");
  assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");
  assert.equal(new Headers(b.requests[0].init.headers).get("Content-Type"), "application/json");
  assert.equal(b.window.location.href, "/tasks");
});

test("apiFetch keeps credentials same-origin and refuses redirects, even if the caller asks otherwise", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  await b.apiFetch("/tasks", { credentials: "include", redirect: "follow" });
  assert.equal(b.requests[0].init.credentials, "same-origin");
  assert.equal(b.requests[0].init.redirect, "error");
});

for (const makeHeaders of [
  () => ({ "X-Request-ID": "synthetic-request", "content-type": "text/plain", authorization: "Bearer override" }),
  () =>
    new Headers({
      "X-Request-ID": "synthetic-request",
      "content-type": "text/plain",
      authorization: "Bearer override",
    }),
  () => [
    ["X-Request-ID", "synthetic-request"],
    ["content-type", "text/plain"],
    ["authorization", "Bearer override"],
  ],
]) {
  for (const caller of ["apiFetch", "http"]) {
    test(`${caller} preserves ${makeHeaders().constructor.name} headers and case-insensitive overrides`, async () => {
      const b = browser(() => ({ status: 200, body: "{}" }));
      const headers = makeHeaders();
      const original = [...new Headers(headers)];
      await b[caller]("/settings", { method: "PUT", body: "payload", headers });
      const sent = new Headers(b.requests[0].init.headers);
      assert.equal(sent.get("X-Request-ID"), "synthetic-request");
      assert.equal(sent.get("Content-Type"), "text/plain");
      assert.equal(sent.get("Authorization"), "Bearer override");
      assert.deepEqual([...new Headers(headers)], original, "do not mutate caller-owned headers");
    });
  }
}

test("http defaults string bodies to JSON and leaves multipart boundaries to the browser", async () => {
  const b = browser(() => ({ status: 200, body: "{}" }));
  await b.http("/settings", { method: "PUT", body: "{}", headers: new Headers({ "X-Request-ID": "json" }) });
  const json = new Headers(b.requests[0].init.headers);
  assert.equal(json.get("Content-Type"), "application/json");
  assert.equal(json.get("Authorization"), "Bearer synthetic-session");
  assert.equal(json.get("X-Request-ID"), "json");
  const multipart = new FormData();
  multipart.append("file", "synthetic");
  await b.http("/workspace/upload", { method: "POST", body: multipart });
  assert.equal(new Headers(b.requests[1].init.headers).get("Content-Type"), null);
  assert.equal(b.requests[1].init.body, multipart);
});

// Render the real settings component functions with minimal hook/JSX adapters.
// Requests still run through the real http and session helpers above.
function settingsCard(b, name, initial = []) {
  const messages = { success: [], error: [] },
    updates = [];
  let slot = 0;
  const react = {
    useState: (value) => {
      const index = slot++;
      return [index in initial ? initial[index] : value, (next) => updates.push({ index, next })];
    },
    useEffect: () => {
      // no-op for test
    },
    useCallback: (callback) => callback,
  };
  const jsx = (type, props) => ({ type, props });
  const exports = {};
  const supervisor = name === "SupervisorStrategyCard";
  const source = supervisor ? "integrations-card" : "p2-cards";
  vm.runInNewContext(transpile(`../src/app/(main)/system/settings/_components/${source}.tsx`), {
    exports,
    require: (module) => {
      if (module === "react") return react;
      if (module === "react/jsx-runtime") return { jsx, jsxs: jsx, Fragment: "fragment" };
      if (module === "@/lib/api") return b;
      if (module === "@/lib/api-fetch") return b;
      if (module === "sonner")
        return {
          toast: {
            success: (message) => messages.success.push(message),
            error: (message) => messages.error.push(message),
          },
        };
      if (module === "lucide-react" || module.startsWith("@/components/ui/"))
        return new Proxy({}, { get: (_, key) => key });
      throw new Error(`Unexpected settings import: ${module}`);
    },
    window: { ...b.window, confirm: () => true, localStorage: { getItem: (key) => b.storage.get(key) } },
  });
  const root = supervisor ? exports.IntegrationsCards : exports.P2IntegrationCards;
  const card = root().props.children.find((child) => child.type.name === name);
  assert.ok(card, name);
  const tree = card.type();
  const find = (predicate, node) => {
    if (!node || typeof node !== "object") return;
    if (predicate(node)) return node;
    const children = node.props?.children;
    for (const child of Array.isArray(children) ? children.flat() : [children]) {
      const found = find(predicate, child);
      if (found) return found;
    }
  };
  return { find: (predicate) => find(predicate, tree), messages, updates };
}

for (const name of ["GateCard", "ContainerCard"]) {
  for (const status of [403, 500]) {
    test(`${name} reports a rejected save (${status}) without changing configuration or claiming success`, async () => {
      const b = browser(() => ({ status, body: '{"error":"Settings could not be saved"}' }));
      const card = settingsCard(b, name);
      const toggle = card.find((node) => node.type === "Switch");
      await assert.doesNotReject(async () => toggle.props.onCheckedChange(true));
      assert.deepEqual(card.messages.success, []);
      assert.deepEqual(card.messages.error, ["Settings could not be saved"]);
      assert.deepEqual(card.updates, []);
      assert.equal(b.requests.length, 1);
    });
  }
  test(`${name} applies a successful save before reporting success`, async () => {
    const saved = { enabled: true, token: "synthetic-entry", image: "synthetic-image", network: "bridge" };
    const b = browser(() => ({ status: 200, body: JSON.stringify(saved) }));
    const card = settingsCard(b, name);
    await card.find((node) => node.type === "Switch").props.onCheckedChange(true);
    assert.deepEqual(card.messages.success, ["Saved"]);
    assert.deepEqual(card.messages.error, []);
    assert.deepEqual(JSON.parse(JSON.stringify(card.updates)), [{ index: 0, next: saved }]);
  });
}

for (const name of ["DoctrinesCard", "PluginsCard"]) {
  test(`${name} reports a failed deletion and does not refresh as though it succeeded`, async () => {
    const b = browser(() => ({ status: 500, body: '{"error":"Deletion failed"}' }));
    const card = settingsCard(b, name, [[{ id: "synthetic", name: "Synthetic", builtin: false }]]);
    const button = card.find((node) => node.type === "Button" && node.props.children === "Delete");
    button.props.onClick();
    await setImmediate();
    assert.equal(b.requests.length, 1);
    assert.deepEqual(card.messages.error, ["Deletion failed"]);
    assert.deepEqual(card.messages.success, []);
  });
}

test("a failed supervisor strategy save preserves the previous selection and reports the server error", async () => {
  const b = browser(() => ({ status: 500, body: '{"error":"Strategy was not saved"}' }));
  const card = settingsCard(b, "SupervisorStrategyCard", ["steady", { enabled: true, strategy: "steady" }]);
  const button = card.find((node) => node.type === "Button" && node.props.children === "Vulnerability validation");
  button.props.onClick();
  await setImmediate();
  assert.deepEqual(card.messages.success, []);
  assert.deepEqual(card.messages.error, ["Strategy was not saved"]);
  assert.deepEqual(card.updates, []);
});

test("clearToken expires the cookie with the attributes setToken writes", () => {
  for (const protocol of ["https:", "http:"]) {
    const b = browser(() => assert.fail("no request expected"), protocol);
    b.auth.clearToken();
    assert.equal(b.storage.has("artex_token"), false);
    assert.ok(b.document.cookie.startsWith("artex_token=;"), b.document.cookie);
    assert.ok(b.document.cookie.includes("max-age=0"));
    assert.ok(b.document.cookie.includes("path=/"));
    assert.ok(b.document.cookie.includes("SameSite=Lax"));
    assert.equal(b.document.cookie.includes("; Secure"), protocol === "https:");
    assert.equal(b.window.location.href, "/tasks");
  }
});

// http() and every API call that used to call fetch itself.
const callers = {
  "http()": (b) => b.http("/tasks"),
  workspaceUpload: (b) => b.api.workspaceUpload("dir", []),
  workspaceDownload: (b) => b.api.workspaceDownload("a.txt"),
  exportFindings: (b) => b.api.exportFindings({ format: "csv", scope: "all" }),
  downloadFindingTrafficBody: (b) => b.api.downloadFindingTrafficBody("1", "2", "request"),
  trafficBlob: (b) => b.api.trafficBlob("abc"),
  trafficExportHAR: (b) => b.api.trafficExportHAR(),
  report: (b) => b.api.report(),
  chatUpload: (b) => b.api.chatUpload("task", "1", []),
  uploadSkill: (b) => b.api.uploadSkill({ name: "s.zip" }),
  changePassword: (b) => b.api.changePassword("old", "new"),
  interceptGetToolConfig: (b) => b.api.interceptGetToolConfig(),
  interceptSetToolConfig: (b) => b.api.interceptSetToolConfig([]),
};

for (const [name, call] of Object.entries(callers)) {
  test(`${name}: a 401 clears the session and redirects to /login`, async () => {
    const b = browser(() => ({ status: 401, body: '{"error":"token is invalid or expired"}' }));
    await assert.rejects(call(b), { name: "ApiError", status: 401, message: "Unauthorized" });
    assert.equal(b.requests.length, 1);
    assert.ok(b.requests[0].url.startsWith("/api/"), b.requests[0].url);
    assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");
    assert.equal(b.storage.has("artex_token"), false);
    assert.ok(b.document.cookie.includes("max-age=0"), b.document.cookie);
    assert.equal(b.window.location.href, "/login");
  });

  test(`${name}: a 403 throws ForbiddenError and keeps the session`, async () => {
    const b = browser(() => ({ status: 403, body: '{"error":"Forbidden"}' }));
    const err = await call(b).then(
      () => assert.fail("expected a rejection"),
      (e) => e,
    );
    assert.ok(err instanceof b.ForbiddenError, String(err));
    assert.ok(err instanceof b.ApiError);
    assert.equal(err.status, 403);
    assert.equal(err.message, "Forbidden");
    assert.equal(b.storage.get("artex_token"), "synthetic-session");
    assert.equal(b.window.location.href, "/tasks");
  });
}

test("a late 401 from a worker profile check leaves a newer login intact", async () => {
  const b = browser(() => ({ status: 401 }));
  const pending = b.api.workerMemoryProfiles();
  assert.equal(b.requests[0].init.headers.Authorization, "Bearer synthetic-session");
  b.auth.setToken("new-session");
  await assert.rejects(pending, { name: "ApiError", status: 401, message: "Unauthorized" });
  assert.equal(b.storage.get("artex_token"), "new-session");
  assert.ok(b.document.cookie.startsWith("artex_token=1;"));
  assert.equal(b.window.location.href, "/tasks");
});

test("a 403 without a JSON body keeps the status-based message http() used", async () => {
  const b = browser(() => ({ status: 403, body: "" }));
  await assert.rejects(b.http("/tasks", { method: "POST", body: "{}" }), (e) => {
    assert.ok(e instanceof b.ForbiddenError);
    assert.equal(e.message, "POST /tasks: 403");
    return true;
  });
});

test("other errors from http() are unchanged", async () => {
  const b = browser(() => ({ status: 409, body: '{"error":"already running"}' }));
  await assert.rejects(b.http("/tasks"), (e) => {
    assert.ok(e instanceof b.ApiError);
    assert.ok(!(e instanceof b.ForbiddenError));
    assert.equal(e.status, 409);
    assert.equal(e.message, "already running");
    return true;
  });
  assert.equal(b.window.location.href, "/tasks");
});

test("openSSE wires the token getter and clearSession into SSEStream", () => {
  const b = browser(() => assert.fail("no request expected"));
  b.openSSE("/events");
  assert.equal(b.sseCalls.length, 1);
  const [url, getToken, unauthorized] = b.sseCalls[0];
  assert.equal(url, "/events");
  assert.equal(getToken, b.getToken);
  assert.equal(unauthorized, b.clearSession);
});

test("sseConnect uses header authentication without a ticket exchange", async () => {
  const b = browser(() => assert.fail("no ticket request expected"));
  await b.sseConnect("/api/update/stream");
  assert.equal(b.sseCalls[0][0], "/api/update/stream");
  assert.equal(b.sseCalls[0][1], b.getToken);
  assert.equal(b.sseCalls[0][2], b.clearSession);
});

test("progress uploads send the session and preserve response and progress", async () => {
  const b = browser(() => ({ status: 200, body: '{"file_count":2}' }));
  const progress = [];
  const body = new FormData();
  const response = await b.apiUpload("/codeaudit/upload", body, (n) => progress.push(n));
  assert.deepEqual(await response.json(), { file_count: 2 });
  assert.deepEqual(progress, [75]);
  assert.equal(b.requests[0].url, "/api/codeaudit/upload");
  assert.equal(new Headers(b.requests[0].init.headers).get("Authorization"), "Bearer synthetic-session");
  assert.equal(b.requests[0].init.body, body);
  assert.equal(new Headers(b.requests[0].init.headers).get("Content-Type"), null);
});

test("progress uploads use the shared 401/403 policy and settle on network failures", async () => {
  for (const status of [401, 403, 0, "network", "abort"]) {
    const b = browser(() => ({ status, body: '{"error":"Access denied"}' }));
    const noop = () => {
      // no-op for test
    };
    await assert.rejects(b.apiUpload("/codeaudit/upload", new FormData(), noop), (error) => {
      if (status === 403) assert.ok(error instanceof b.ForbiddenError);
      else if (status === 401) assert.match(error.message, /Unauthorized/);
      else if (status === "abort") assert.match(error.message, /cancelled/);
      else assert.match(error.message, /network/);
      return true;
    });
    assert.equal(b.storage.has("artex_token"), status !== 401);
    assert.equal(b.window.location.href, status === 401 ? "/login" : "/tasks");
  }
});

test("a 401 from /auth/login keeps the session and reports the server message", async () => {
  const b = browser(() => ({ status: 401, body: '{"error":"Incorrect username or password"}' }));
  const err = await b.api.login("ARTEX", "wrong").then(
    () => assert.fail("login should fail"),
    (e) => e,
  );
  assert.ok(err instanceof b.ApiError, String(err));
  assert.equal(err.status, 401);
  assert.equal(err.message, "Incorrect username or password");
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(b.window.location.href, "/tasks");
  assert.ok(!b.document.cookie.includes("max-age=0"), b.document.cookie);
});

test("a 401 from /auth/login without a JSON body falls back to Unauthorized", async () => {
  const b = browser(() => ({ status: 401, body: "<html>401</html>" }));
  const err = await b.api.login("ARTEX", "wrong").then(
    () => assert.fail("login should fail"),
    (e) => e,
  );
  assert.ok(err instanceof b.ApiError && err.status === 401 && err.message === "Unauthorized", String(err));
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(b.window.location.href, "/tasks");
});

test("changePassword keeps the session on a wrong current password", async () => {
  const b = browser(() => ({ status: 403, body: '{"error":"Current password is wrong"}' }));
  const err = await b.api.changePassword("old", "new").then(
    () => assert.fail("change-password should fail"),
    (e) => e,
  );
  assert.ok(err instanceof b.ForbiddenError, String(err));
  assert.equal(err.status, 403);
  assert.equal(err.message, "Current password is wrong");
  assert.equal(b.storage.get("artex_token"), "synthetic-session");
  assert.equal(b.window.location.href, "/tasks");
});

test("FormData uploads leave Content-Type to the browser", async () => {
  for (const call of [
    (b) => b.api.workspaceUpload("dir", []),
    (b) => b.api.chatUpload("task", "1", []),
    (b) => b.api.uploadSkill({ name: "s.zip" }),
  ]) {
    const b = browser(() => ({ status: 200, body: "{}" }));
    await call(b);
    assert.equal(b.requests.length, 1);
    assert.equal(new Headers(b.requests[0].init.headers).get("Content-Type"), null);
  }
});

// Only the shared helper and the SSE client touch the network directly. Everything
// else goes through apiFetch, so 401 and 403 are handled in one place. The parse
// ignores comments and string literals; aliases of fetch cannot be detected.
test("no other source file calls the network directly", () => {
  const src = new URL("../src/", import.meta.url);
  const allowed = new Set(["lib/api-fetch.ts", "lib/sse.ts"]);
  const direct = (file, text) => {
    const kinds = {
      tsx: ts.ScriptKind.TSX,
      jsx: ts.ScriptKind.JSX,
      js: ts.ScriptKind.JS,
      mjs: ts.ScriptKind.JS,
      cjs: ts.ScriptKind.JS,
    };
    const kind = kinds[file.slice(file.lastIndexOf(".") + 1)] ?? ts.ScriptKind.TS;
    const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
    let found = false;
    const visit = (node) => {
      if (found) return;
      if (ts.isCallExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee)) {
          if (callee.text === "fetch" || callee.text === "sendBeacon") found = true;
        } else if (ts.isPropertyAccessExpression(callee)) {
          const name = callee.name.text;
          const base = callee.expression;
          if (name === "fetch" && ts.isIdentifier(base) && ["window", "globalThis", "self"].includes(base.text))
            found = true;
          if (name === "sendBeacon") found = true;
        }
      } else if (ts.isNewExpression(node)) {
        const callee = node.expression;
        if (ts.isIdentifier(callee) && ["XMLHttpRequest", "EventSource"].includes(callee.text)) found = true;
      }
      ts.forEachChild(node, visit);
    };
    visit(sf);
    return found;
  };
  const offenders = [];
  for (const entry of readdirSync(src, { recursive: true })) {
    const file = String(entry).split(sep).join("/");
    if (!/\.(ts|tsx|js|mjs|cjs|jsx)$/.test(file) || allowed.has(file)) continue;
    if (/\.(test|spec)\.[cm]?[jt]sx?$/.test(file)) continue;
    if (direct(file, readFileSync(new URL(file, src), "utf8"))) offenders.push(file);
  }
  assert.deepEqual(offenders, []);
});

test("the side menu asks for the number of pending approvals, not for their contents", async () => {
  const { api, requests } = browser(() => ({ status: 200, body: '{"count":3}' }));
  assert.equal(await api.interceptPendingCount(), 3);
  assert.deepEqual(
    requests.map((r) => r.url),
    ["/api/intercept/pending/count"],
  );
});
