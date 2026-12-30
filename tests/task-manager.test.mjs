import assert from "node:assert/strict";
import test from "node:test";
import {
  BOOT_MAGIC,
  evaluateChecks,
  validateManifest,
} from "../task-manager/verdict.js";

const sha256 = "a".repeat(64);
const manifest = {
  version: "0.3.1",
  abi: 4,
  sha256,
  modules: ["clock", "vfs"],
  bootloader: { name: "browser-wasm", version: "1", kernel: "unikern.wasm" },
};

function healthyFacts(overrides = {}) {
  return {
    imports: [],
    missingExports: [],
    magic: BOOT_MAGIC,
    abi: 4,
    securityMode: 1,
    manifest,
    manifestProblems: [],
    sha256,
    moduleCount: 2,
    modules: [
      { id: 1, name: "clock", state: 0, crashes: 0, capabilities: 0b010011, startable: true },
      { id: 2, name: "vfs", state: 0, crashes: 0, capabilities: 0, startable: false },
    ],
    eventCount: 0,
    oldestEventSequence: 0,
    ...overrides,
  };
}

test("healthy artifact is healthy but explicitly unattested", () => {
  const result = evaluateChecks(healthyFacts());
  assert.equal(result.verdict, "healthy");
  assert.equal(result.verdictLabel, "healthy (unattested)");
  assert.ok(result.checks.some(check => check.category === "attestation"));
});

test("missing export is compromised before instantiation", () => {
  const result = evaluateChecks(healthyFacts({ missingExports: ["unikern_module_id"] }));
  assert.equal(result.verdict, "compromised");
});

test("unexpected import is compromised", () => {
  const result = evaluateChecks(healthyFacts({ imports: ["env.host_call"] }));
  assert.equal(result.verdict, "compromised");
});

test("wrong hash is compromised and missing hash is only warning", () => {
  assert.equal(evaluateChecks(healthyFacts({ sha256: "b".repeat(64) })).verdict, "compromised");
  const unconfigured = { ...manifest, sha256: "" };
  assert.equal(
    evaluateChecks(healthyFacts({ manifest: unconfigured })).verdict,
    "warning",
  );
});

test("wrong ABI and module-control capability are compromised", () => {
  assert.equal(evaluateChecks(healthyFacts({ abi: 3 })).verdict, "compromised");
  const modules = healthyFacts().modules;
  modules[0] = { ...modules[0], capabilities: 32 };
  assert.equal(evaluateChecks(healthyFacts({ modules })).verdict, "compromised");
});

test("malformed manifest is reported", () => {
  const problems = validateManifest({ ...manifest, abi: 3, sha256: "nope" });
  assert.ok(problems.some(problem => problem.includes("ABI")));
  assert.ok(problems.some(problem => problem.includes("SHA-256")));
  assert.deepEqual(validateManifest(manifest), []);
});

test("truncated event log is warning with sequence detail", () => {
  const result = evaluateChecks(healthyFacts({ eventCount: 32, oldestEventSequence: 8 }));
  assert.equal(result.verdict, "warning");
  assert.ok(result.checks.some(check => check.detail.includes("oldest retained sequence is 8")));
});
