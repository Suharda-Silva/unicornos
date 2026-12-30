import {
  EVENT_NAMES,
  EXPECTED_ABI,
  MAX_MODULES,
  MAX_MODULE_NAME_BYTES,
  MAX_RETAINED_EVENTS,
  REQUIRED_EXPORTS,
  STATE_NAMES,
  evaluateChecks,
  unsigned,
  validateManifest,
  validateReleaseManifest,
} from "./verdict.js";

// Canonical artifact name. Fallbacks are a temporary migration aid for
// downloads from v0.3.0 and earlier and will be removed in v0.4.0.
const KERNEL_NAMES = ["unikern.wasm", "UniKern.wasm", "kernel.wasm"];

const verdictNode = document.querySelector("#verdict");
const factsNode = document.querySelector("#kernel-facts");
const checksNode = document.querySelector("#checks");
const modulesNode = document.querySelector("#modules");
const eventsNode = document.querySelector("#events");

function fact(label, value) {
  const dt = document.createElement("dt");
  const dd = document.createElement("dd");
  dt.textContent = label;
  dd.textContent = value;
  factsNode.append(dt, dd);
}

function renderChecks(checks) {
  for (const entry of checks) {
    const item = document.createElement("li");
    item.className = `check ${entry.level}`;
    const dot = document.createElement("span");
    dot.className = "dot";
    const text = document.createElement("span");
    text.textContent = `[${entry.category}] ${entry.label}`;
    if (entry.detail) {
      const small = document.createElement("small");
      small.textContent = entry.detail;
      text.append(small);
    }
    item.append(dot, text);
    checksNode.append(item);
  }
}

function renderVerdict(result) {
  verdictNode.className = `badge ${result.verdict}`;
  verdictNode.textContent = result.verdictLabel;
  renderChecks(result.checks);
}

function emptyRow(body, columns, message) {
  const row = document.createElement("tr");
  const cell = document.createElement("td");
  cell.colSpan = columns;
  cell.className = "empty";
  cell.textContent = message;
  row.append(cell);
  body.append(row);
}

async function digest(bytes) {
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(hash)].map(value => value.toString(16).padStart(2, "0")).join("");
}

async function loadKernel() {
  for (const name of KERNEL_NAMES) {
    const response = await fetch(name, { cache: "no-store" });
    if (response.ok) {
      if (name !== KERNEL_NAMES[0]) {
        console.warn(`Deprecated kernel filename ${name}; rename it to unikern.wasm`);
      }
      return { name, bytes: await response.arrayBuffer() };
    }
  }
  throw new Error(`Kernel WASM not found. Expected ${KERNEL_NAMES[0]}`);
}

async function loadManifest() {
  try {
    const response = await fetch("kernel-manifest.json", { cache: "no-store" });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  }
}

async function loadReleaseManifest() {
  try {
    const response = await fetch("unikern-release-manifest.json", { cache: "no-store" });
    if (response.status === 404) return { manifest: null, status: "missing" };
    if (!response.ok) return { manifest: null, status: "error", error: `HTTP ${response.status}` };
    try {
      return { manifest: await response.json(), status: "available" };
    } catch {
      return { manifest: null, status: "malformed", error: "invalid JSON" };
    }
  } catch {
    return { manifest: null, status: "error", error: "release manifest could not be fetched" };
  }
}

async function inspectReleaseFiles(releaseManifest, releaseManifestProblems, kernelName, artifactHash) {
  const bundleFileHashes = {};
  let bundleArchiveSha256 = null;
  if (!releaseManifest || releaseManifestProblems.length) {
    return { bundleArchiveSha256, bundleFileHashes };
  }

  bundleFileHashes["unikern.wasm"] = kernelName === "unikern.wasm" ? artifactHash : null;
  for (const entry of releaseManifest.moduleManifests) {
    try {
      const response = await fetch(entry.path.split("/").map(encodeURIComponent).join("/"), {
        cache: "no-store",
      });
      if (response.ok) bundleFileHashes[entry.path] = await digest(await response.arrayBuffer());
      else bundleFileHashes[entry.path] = null;
    } catch {
      bundleFileHashes[entry.path] = null;
    }
  }

  try {
    const response = await fetch(encodeURIComponent(releaseManifest.bundle.name), { cache: "no-store" });
    if (response.ok) bundleArchiveSha256 = await digest(await response.arrayBuffer());
  } catch {
    // The release archive is optional in a locally served Task Manager folder.
  }
  return { bundleArchiveSha256, bundleFileHashes };
}

function readName(kernel, index) {
  const ptr = unsigned(kernel.unikern_module_name_ptr(index));
  const len = unsigned(kernel.unikern_module_name_len(index));
  const memoryBytes = kernel.memory.buffer.byteLength;
  if (!ptr || len > MAX_MODULE_NAME_BYTES || ptr + len > memoryBytes) {
    throw new Error(`module ${index} name is out of bounds`);
  }
  return new TextDecoder().decode(new Uint8Array(kernel.memory.buffer, ptr, len));
}

async function main() {
  const { name: kernelName, bytes } = await loadKernel();
  const sha256 = await digest(bytes);
  const manifest = await loadManifest();
  const manifestProblems = validateManifest(manifest);
  const releaseManifestResult = await loadReleaseManifest();
  const releaseManifest = releaseManifestResult.manifest;
  const releaseManifestProblems = releaseManifest
    ? validateReleaseManifest(releaseManifest)
    : [];
  const { bundleArchiveSha256, bundleFileHashes } = await inspectReleaseFiles(
    releaseManifest,
    releaseManifestProblems,
    kernelName,
    sha256,
  );

  fact("Artifact", kernelName);
  fact("SHA-256", sha256);
  fact("Expected ABI", String(EXPECTED_ABI));
  fact("Manifest", manifest ? `version ${manifest.version}` : "missing");
  fact(
    "Release manifest",
    releaseManifest ? `UniKern ${releaseManifest.unikernVersion}` : releaseManifestResult.status,
  );
  fact("Observation scope", "private kernel copy, not the live terminal instance");

  const module = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(module).map(entry => `${entry.module}.${entry.name}`);
  const exports = WebAssembly.Module.exports(module).map(entry => entry.name);
  const missingExports = REQUIRED_EXPORTS.filter(name => !exports.includes(name));

  // Structural checks happen before instantiation or any kernel call. A
  // malformed artifact gets a compromised verdict, not a generic failure.
  if (missingExports.length || imports.length) {
    const result = evaluateChecks({
      imports,
      missingExports,
      manifest,
      manifestProblems,
      releaseManifest,
      releaseManifestProblems,
      releaseManifestStatus: releaseManifestResult.status,
      releaseManifestError: releaseManifestResult.status === "malformed"
        ? releaseManifestResult.error
        : undefined,
      kernelName,
      bundleFileHashes,
      bundleArchiveSha256,
      sha256,
      modules: [],
    });
    fact("Attestation", result.attestationState);
    renderVerdict(result);
    emptyRow(modulesNode, 6, "Kernel was not instantiated because structural checks failed.");
    emptyRow(eventsNode, 4, "No events inspected.");
    return;
  }

  const releaseChecks = evaluateChecks({
    imports,
    missingExports,
    manifest,
    manifestProblems,
    releaseManifest,
    releaseManifestProblems,
    releaseManifestStatus: releaseManifestResult.status,
    releaseManifestError: releaseManifestResult.status === "malformed"
      ? releaseManifestResult.error
      : undefined,
    kernelName,
    bundleFileHashes,
    bundleArchiveSha256,
    sha256,
  });
  if (releaseChecks.verdict === "compromised") {
    fact("Attestation", releaseChecks.attestationState);
    renderVerdict(releaseChecks);
    emptyRow(modulesNode, 6, "Kernel was not instantiated because release integrity checks failed.");
    emptyRow(eventsNode, 4, "No events inspected.");
    return;
  }

  const instance = await WebAssembly.instantiate(module, {});
  const kernel = instance.exports;
  const magic = unsigned(kernel.unikern_init());
  const abi = unsigned(kernel.unikern_abi_version());
  const securityMode = unsigned(kernel.unikern_security_mode());
  const capabilityMask = unsigned(kernel.unikern_capability_mask());
  const moduleCount = unsigned(kernel.unikern_module_count());
  const eventCount = unsigned(kernel.unikern_event_count());
  const eventTotal = unsigned(kernel.unikern_event_total());
  const oldestEventSequence = unsigned(kernel.unikern_event_oldest_sequence());

  fact("ABI", `${abi}${manifest ? ` / manifest ${manifest.abi}` : " / manifest missing"}`);
  fact("Boot magic", `0x${magic.toString(16).padStart(8, "0")}`);
  fact("Imports", "none");
  fact("Security mode", securityMode === 1 ? "capability, deny by default" : `unknown (${securityMode})`);
  fact("System capability mask", `0x${capabilityMask.toString(16).padStart(8, "0")}`);
  fact("Events", `${eventCount} retained, ${eventTotal} total, oldest sequence ${oldestEventSequence}`);

  if (moduleCount > MAX_MODULES) {
    throw new Error(`module count ${moduleCount} exceeds bound ${MAX_MODULES}`);
  }
  if (eventCount > MAX_RETAINED_EVENTS) {
    throw new Error(`retained event count ${eventCount} exceeds bound ${MAX_RETAINED_EVENTS}`);
  }

  const modules = [];
  for (let index = 0; index < moduleCount; index += 1) {
    const entry = {
      id: unsigned(kernel.unikern_module_id(index)),
      state: unsigned(kernel.unikern_module_state(index)),
      crashes: unsigned(kernel.unikern_module_crashes(index)),
      capabilities: unsigned(kernel.unikern_module_caps(index)),
      startable: unsigned(kernel.unikern_module_startable(index)) === 1,
      name: readName(kernel, index),
    };
    modules.push(entry);
    const row = document.createElement("tr");
    for (const value of [
      entry.id,
      STATE_NAMES[entry.state] || `unknown (${entry.state})`,
      entry.crashes,
      `0x${entry.capabilities.toString(16).padStart(4, "0")}`,
      entry.startable ? "yes" : "no",
      entry.name,
    ]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    modulesNode.append(row);
  }
  if (moduleCount === 0) emptyRow(modulesNode, 6, "No modules registered.");

  for (let index = 0; index < eventCount; index += 1) {
    const sequence = unsigned(kernel.unikern_event_sequence(index));
    const moduleId = unsigned(kernel.unikern_event_module(index));
    const code = unsigned(kernel.unikern_event_code(index));
    const row = document.createElement("tr");
    for (const value of [sequence, moduleId, code, EVENT_NAMES[code] || "unknown"]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    eventsNode.append(row);
  }
  if (eventCount === 0) emptyRow(eventsNode, 4, "No events recorded yet.");

  const result = evaluateChecks({
    imports,
    missingExports,
    magic,
    abi,
    securityMode,
    manifest,
    manifestProblems,
    releaseManifest,
    releaseManifestProblems,
    releaseManifestStatus: releaseManifestResult.status,
    releaseManifestError: releaseManifestResult.status === "malformed"
      ? releaseManifestResult.error
      : undefined,
    kernelName,
    bundleFileHashes,
    bundleArchiveSha256,
    sha256,
    moduleCount,
    modules,
    eventCount,
    oldestEventSequence,
  });
  fact("Attestation", result.attestationState);
  renderVerdict(result);
}

main().catch(error => {
  verdictNode.className = "badge compromised";
  verdictNode.textContent = "compromised";
  renderChecks([
    {
      category: "structural",
      label: "Task Manager could not inspect the kernel",
      level: "bad",
      detail: error.message,
    },
  ]);
});
