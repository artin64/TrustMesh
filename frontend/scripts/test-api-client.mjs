import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";
import ts from "typescript";
import { fileURLToPath } from "node:url";

const sourcePath = fileURLToPath(new URL("../src/lib/api.ts", import.meta.url));
const source = await readFile(sourcePath, "utf8");
const compiled = ts.transpileModule(source, {
  compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
}).outputText;

let fetchImpl = async () => { throw new Error("fetch mock was not configured"); };
const module = { exports: {} };
const context = vm.createContext({
  module,
  exports: module.exports,
  fetch: (...args) => fetchImpl(...args),
  AbortController,
  setTimeout,
  clearTimeout,
});
new vm.Script(compiled, { filename: "api-client.cjs" }).runInContext(context);
const { api, ApiError } = module.exports;

fetchImpl = async () => new Response(JSON.stringify({ error: { code: "unauthorized", message: "Authentication required." } }), {
  status: 401,
  headers: { "content-type": "application/json", "x-request-id": "request-12345678" },
});
await assert.rejects(api.get("/auth/me"), (error) => {
  assert.ok(error instanceof ApiError);
  assert.equal(error.status, 401);
  assert.equal(error.code, "unauthorized");
  assert.equal(error.requestId, "request-12345678");
  return true;
});

fetchImpl = (_url, { signal }) => new Promise((_resolve, reject) => {
  signal.addEventListener("abort", () => reject(new Error("aborted by timeout")), { once: true });
});
await assert.rejects(api.get("/slow", undefined, 5), (error) => {
  assert.ok(error instanceof ApiError);
  assert.equal(error.code, "request_timeout");
  return true;
});

fetchImpl = async () => new Response("not-json", { status: 200, headers: { "content-type": "application/json" } });
await assert.rejects(api.get("/malformed"), (error) => {
  assert.ok(error instanceof ApiError);
  assert.equal(error.code, "invalid_response");
  return true;
});

console.log("PASS: API errors retain request IDs; stalled requests time out; malformed JSON is rejected.");
