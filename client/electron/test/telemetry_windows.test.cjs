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

const { windowsPowerShellArgs } = require("../dist/main/telemetry");

test("traffic sampling starts PowerShell hidden and non-interactive", () => {
  const script = "Write-Output test";
  const args = windowsPowerShellArgs(script);

  assert.deepEqual(args.slice(0, -1), [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-WindowStyle",
    "Hidden",
    "-ExecutionPolicy",
    "Bypass",
    "-Command",
  ]);
  assert.equal(args.at(-1), script);
});
