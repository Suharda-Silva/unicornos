import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  BOOT_MAGIC,
  EXPECTED_ABI,
  EXPECTED_KERNEL_VERSION,
  EXPECTED_KERNEL_SHA256,
  validateReleaseManifest,
  evaluateChecks,
  validateManifest,
} from "../task-manager/verdict.js";
import { ObserverClient } from "../task-manager/observer-client.js";
import { renderPrincipals } from "../task-manager/live-view.js";

const sha256 = EXPECTED_KERNEL_SHA256;
const manifest = {
  version: "0.7.0",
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
  unikernVersion: "0.7.0",
  abiVersion: 4,
  sourceCommit: "f".repeat(40),
  artifact: { name: "unikern.wasm", sha256 },
  moduleManifests: [
    { path: "modules/clock.manifest.json", sha256: clockManifestHash },
    { path: "modules/vfs.manifest.json", sha256: vfsManifestHash },
  ],
  bundle: {
    name: "unikern-web-v0.7.0.zip",
    sha256: archiveHash,
    contents: [
      { path: "unikern.wasm", sha256 },
      { path: "index.html", sha256: indexHash },
      { path: "modules/clock.manifest.json", sha256: clockManifestHash },
      { path: "modules/vfs.manifest.json", sha256: vfsManifestHash },
    ],
  },
  buildWorkflow: { ref: "refs/tags/v0.7.0", runId: "123456" },
};

test("Task Manager pin matches its kernel manifest", () => {
  const kernelManifest = JSON.parse(
    readFileSync(new URL("../task-manager/kernel-manifest.json", import.meta.url), "utf8"),
  );
  assert.equal(EXPECTED_KERNEL_VERSION, "0.7.0");
  assert.equal(EXPECTED_KERNEL_SHA256, "0f71eef407003102cab8945137f3aaa763fc6bcf31ef206edbf4d226c497260b");
  assert.equal(kernelManifest.version, EXPECTED_KERNEL_VERSION);
  assert.equal(kernelManifest.abi, EXPECTED_ABI);
  assert.equal(kernelManifest.sha256, EXPECTED_KERNEL_SHA256);
});

function liveSnapshot(overrides = {}) {
  return {
    protocol: 1,
    kernel: {
      version: "0.7.0",
      abi: 4,
      bootState: "running",
      uptimeTicks: 12,
      uptimeSeconds: 12,
    },
    securityMode: 1,
    modules: [
      { id: 1, name: "clock", state: "running", crashes: 0, capabilities: ["clock"], startable: true },
      { id: 2, name: "vfs", state: "stopped", crashes: 0, capabilities: [], startable: false },
    ],
    ipc: { sent: 3, received: 2, dropped: 0, denied: 0, depth: 1 },
    events: {
      retained: 1,
      total: 1,
      oldestSequence: 0,
      entries: [{ sequence: 0, moduleId: 1, state: "running" }],
    },
    principals: [{ id: "client-1", role: "observer", connectedAt: "2026-01-01T00:00:00.000Z" }],
    ...overrides,
  };
}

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

test("artifact hash is checked against the pin without a usable manifest hash", () => {
  for (const overrides of [
    { manifest: null, manifestProblems: [] },
    { manifest: { ...manifest, sha256: "" }, manifestProblems: [] },
  ]) {
    const result = evaluateChecks(healthyFacts({
      ...overrides,
      sha256: "9".repeat(64),
    }));
    assert.equal(result.verdict, "compromised");
    assert.ok(result.checks.some(check =>
      check.label === "Artifact SHA-256 does not match the Task Manager pin"));
  }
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

test("fresh live snapshot feeds behavioural health checks", () => {
  const facts = healthyFacts({ attestationState: "attested" });
  delete facts.modules;
  delete facts.moduleCount;
  delete facts.eventCount;
  delete facts.oldestEventSequence;
  delete facts.abi;
  delete facts.magic;
  delete facts.securityMode;
  const result = evaluateChecks({
    ...facts,
    liveSnapshot: liveSnapshot(),
    liveSnapshotReceivedAt: 1000,
    now: 2000,
  });
  assert.equal(result.verdict, "healthy");
  assert.ok(result.checks.some(check => check.label === "Live host snapshot is fresh"));
  assert.ok(result.checks.some(check => check.label === "Live IPC counters received"));
});

test("missing and stale live snapshots never report healthy", () => {
  for (const facts of [
    { liveSnapshot: null },
    { liveSnapshot: liveSnapshot(), liveSnapshotReceivedAt: 1000, now: 7000 },
  ]) {
    const result = evaluateChecks({
      ...healthyFacts({ attestationState: "attested" }),
      ...facts,
    });
    assert.equal(result.verdict, "warning");
    assert.ok(result.checks.some(check =>
      check.category === "behaviour" &&
      /unavailable|stale/.test(check.label)));
  }
});

test("live crashes, truncation and module-control capability affect behavioural health", () => {
  const snapshot = liveSnapshot({
    modules: [
      { id: 1, name: "clock", state: "crashed", crashes: 1, capabilities: ["module"], startable: true },
      { id: 2, name: "vfs", state: "stopped", crashes: 0, capabilities: [], startable: false },
    ],
    events: {
      retained: 32,
      total: 40,
      oldestSequence: 8,
      entries: Array.from({ length: 32 }, (_, index) => ({
        sequence: index + 8,
        moduleId: 1,
        state: "running",
      })),
    },
  });
  const result = evaluateChecks({
    ...healthyFacts({ attestationState: "attested" }),
    liveSnapshot: snapshot,
    liveSnapshotReceivedAt: 1000,
    now: 2000,
  });
  assert.equal(result.verdict, "compromised");
  assert.ok(result.checks.some(check => check.label === "Live modules report crashes"));
  assert.ok(result.checks.some(check => check.label === "Live event log has been truncated"));
  assert.ok(result.checks.some(check => check.label === "A live module reports module-control capability"));
});

test("observer client only emits protocol-v1 read-only message types", () => {
  const messages = [];
  const listeners = new Map();
  const port = {
    addEventListener: (type, listener) => listeners.set(type, listener),
    postMessage: message => messages.push(message),
    start() {},
    close() {},
    dispatch(type, data) {
      listeners.get(type)?.({ data });
    },
  };
  const observer = new ObserverClient({
    workerFactory: () => ({ port, addEventListener() {} }),
  });

  observer.connect();
  assert.deepEqual(messages[0], { type: "connect", protocol: 1, role: "observer" });
  port.dispatch("message", { type: "connected", protocol: 1, role: "observer" });
  port.dispatch("message", {
    type: "response",
    requestId: messages.find(message => message.type === "snapshot").requestId,
    snapshot: liveSnapshot(),
  });
  observer.dispose();

  assert.deepEqual(
    messages.map(message => message.type),
    ["connect", "snapshot", "subscribe", "disconnect"],
  );
  assert.ok(messages.every(message =>
    ["connect", "snapshot", "subscribe", "unsubscribe", "disconnect"].includes(message.type)));
  assert.equal(observer.send, undefined);
  assert.equal(observer.command, undefined);
  assert.equal(observer.start, undefined);
  assert.equal(observer.stop, undefined);
});

test("principals render as unverified same-origin client data", () => {
  const previousDocument = globalThis.document;
  globalThis.document = {
    createElement: tagName => ({
      tagName,
      children: [],
      append(child) { this.children.push(child); },
      replaceChildren(...children) { this.children = children; },
      set textContent(value) { this.text = value; },
      get textContent() { return this.text; },
    }),
  };
  try {
    const body = {
      children: [],
      replaceChildren(...children) { this.children = children; },
      append(child) { this.children.push(child); },
    };
    renderPrincipals(body, liveSnapshot().principals);
    assert.deepEqual(body.children[0].children.map(cell => cell.textContent), [
      "client-1",
      "observer",
      "2026-01-01T00:00:00.000Z",
    ]);
  } finally {
    globalThis.document = previousDocument;
  }
});
