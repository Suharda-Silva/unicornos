import assert from "node:assert/strict";
import test from "node:test";
import {
  BOOT_MAGIC,
  validateReleaseManifest,
  evaluateChecks,
  validateManifest,
} from "../task-manager/verdict.js";

const sha256 = "a".repeat(64);
const manifest = {
  version: "0.3.2",
  abi: 4,
  sha256,
  modules: ["clock", "vfs"],
  bootloader: { name: "browser-wasm", version: "1", kernel: "unikern.wasm" },
};
const clockManifestHash = "b".repeat(64);
const vfsManifestHash = "c".repeat(64);
const indexHash = "d".repeat(64);
const archiveHash = "e".repeat(64);
const releaseManifest = {
  manifestVersion: 1,
  unikernVersion: "0.3.2",
  abiVersion: 4,
  sourceCommit: "f".repeat(40),
  artifact: { name: "unikern.wasm", sha256 },
  moduleManifests: [
    { path: "modules/clock.manifest.json", sha256: clockManifestHash },
    { path: "modules/vfs.manifest.json", sha256: vfsManifestHash },
  ],
  bundle: {
    name: "unikern-web-v0.3.2.zip",
    sha256: archiveHash,
    contents: [
      { path: "unikern.wasm", sha256 },
      { path: "index.html", sha256: indexHash },
      { path: "modules/clock.manifest.json", sha256: clockManifestHash },
      { path: "modules/vfs.manifest.json", sha256: vfsManifestHash },
    ],
  },
  buildWorkflow: { ref: "refs/tags/v0.3.2", runId: "123456" },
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
    releaseManifest,
    releaseManifestProblems: [],
    releaseManifestStatus: "available",
    kernelName: "unikern.wasm",
    bundleFileHashes: {
      "unikern.wasm": sha256,
      "modules/clock.manifest.json": clockManifestHash,
      "modules/vfs.manifest.json": vfsManifestHash,
    },
    bundleArchiveSha256: archiveHash,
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

test("valid artifact remains unverified when provenance is unknown", () => {
  const result = evaluateChecks(healthyFacts());
  assert.equal(result.verdict, "warning");
  assert.equal(result.verdictLabel, "warning");
  assert.ok(result.checks.some(check =>
    check.category === "attestation" && check.label === "Attestation is unknown"));
});

test("attestation states have separate verdicts", () => {
  const states = [
    ["attested", "healthy", "Attestation verified"],
    ["unsigned", "warning", "Release has no manifest"],
    ["mismatched", "compromised", "Attestation or release binding mismatched"],
    ["unknown", "warning", "Attestation is unknown"],
  ];
  for (const [attestationState, verdict, label] of states) {
    const result = evaluateChecks(healthyFacts({ attestationState }));
    assert.equal(result.verdict, verdict, attestationState);
    assert.ok(result.checks.some(check =>
      check.category === "attestation" && check.label === label), attestationState);
  }
});

test("missing release manifest is unsigned and never healthy", () => {
  const result = evaluateChecks(healthyFacts({
    releaseManifest: null,
    releaseManifestStatus: "missing",
    bundleFileHashes: undefined,
    bundleArchiveSha256: undefined,
  }));
  assert.equal(result.verdict, "warning");
  assert.ok(result.checks.some(check =>
    check.category === "attestation" && check.label === "Release has no manifest"));
});

test("tampered artifact produces a compromised verdict", () => {
  const result = evaluateChecks(healthyFacts({ sha256: "9".repeat(64) }));
  assert.equal(result.verdict, "compromised");
  assert.ok(result.checks.some(check => check.category === "integrity" && check.level === "bad"));
});

test("tampered release manifest produces a compromised verdict", () => {
  const tampered = structuredClone(releaseManifest);
  tampered.artifact.sha256 = "9".repeat(64);
  tampered.bundle.contents.find(entry => entry.path === "unikern.wasm").sha256 = "9".repeat(64);
  const result = evaluateChecks(healthyFacts({
    releaseManifest: tampered,
    releaseManifestProblems: validateReleaseManifest(tampered),
  }));
  assert.equal(result.verdict, "compromised");
  assert.ok(result.checks.some(check => check.category === "integrity" && check.level === "bad"));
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

test("release manifest validates its structure and artifact-module bundle bindings", () => {
  assert.deepEqual(validateReleaseManifest(releaseManifest), []);
  const malformed = structuredClone(releaseManifest);
  malformed.bundle.contents.find(entry => entry.path === "unikern.wasm").sha256 = "9".repeat(64);
  assert.ok(validateReleaseManifest(malformed).some(problem =>
    problem.includes("canonical artifact hash")));
  malformed.moduleManifests[0] = null;
  assert.ok(validateReleaseManifest(malformed).length > 0);
});

test("tampered available module manifest is compromised", () => {
  const result = evaluateChecks(healthyFacts({
    bundleFileHashes: {
      "unikern.wasm": sha256,
      "modules/clock.manifest.json": "9".repeat(64),
      "modules/vfs.manifest.json": vfsManifestHash,
    },
  }));
  assert.equal(result.verdict, "compromised");
});

test("truncated event log is warning with sequence detail", () => {
  const result = evaluateChecks(healthyFacts({ eventCount: 32, oldestEventSequence: 8 }));
  assert.equal(result.verdict, "warning");
  assert.ok(result.checks.some(check => check.detail.includes("oldest retained sequence is 8")));
});
