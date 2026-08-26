const assert = require("node:assert/strict");
const { test } = require("node:test");
const Module = require("node:module");

const originalLoad = Module._load;
Module._load = function loadElectronStub(request, parent, isMain) {
  if (request === "electron") {
    return { app: { getAppPath: () => process.cwd() } };
  }
  return originalLoad.call(this, request, parent, isMain);
};

const { windowsFlowHelperArgs } = require("../dist/main/localapi");

test("traffic sampling uses the native Windows flow helper", () => {
  assert.deepEqual(windowsFlowHelperArgs([
    "100.64.0.3",
    "fd7a:115c:a1e0::3",
    "100.64.0.3",
  ]), [
    "windows-flows",
    "-ip",
    "100.64.0.3",
    "-ip",
    "fd7a:115c:a1e0::3",
  ]);
});
