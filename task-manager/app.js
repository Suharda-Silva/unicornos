const REQUIRED_EXPORTS = [
  "unikern_init",
  "unikern_abi_version",
  "unikern_module_count",
  "unikern_module_state",
  "unikern_module_crashes",
  "unikern_module_caps",
  "unikern_module_name_ptr",
  "unikern_module_name_len",
  "unikern_event_count",
  "unikern_event_module",
  "unikern_event_code",
  "unikern_security_mode",
  "unikern_capability_mask",
];

const KERNEL_NAMES = ["UniKern.wasm", "unikern.wasm", "kernel.wasm"];
const STATE_NAMES = ["stopped", "running", "crashed", "starting"];
const EVENT_NAMES = ["stopped", "running", "crashed", "starting"];
const BOOT_MAGIC = 0x554e494b;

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

function check(label, level, detail) {
  const item = document.createElement("li");
  item.className = `check ${level}`;
  const dot = document.createElement("span");
  dot.className = "dot";
  const text = document.createElement("span");
  text.textContent = label;
  if (detail) {
    const small = document.createElement("small");
    small.textContent = detail;
    text.append(small);
  }
  item.append(dot, text);
  checksNode.append(item);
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
    if (response.ok) return { name, bytes: await response.arrayBuffer() };
  }
  throw new Error(`Kernel WASM not found. Expected one of: ${KERNEL_NAMES.join(", ")}`);
}

function readName(kernel, index) {
  const ptr = kernel.unikern_module_name_ptr(index);
  const len = kernel.unikern_module_name_len(index);
  if (!ptr || !len) return "";
  return new TextDecoder().decode(new Uint8Array(kernel.memory.buffer, ptr, len));
}

async function loadManifest() {
  try {
    const response = await fetch("kernel-manifest.json", { cache: "no-store" });
    return response.ok ? await response.json() : null;
  } catch {
    return null;
  }
}

async function main() {
  const { name: kernelName, bytes } = await loadKernel();
  const sha256 = await digest(bytes);
  const module = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(module);
  const exports = WebAssembly.Module.exports(module).map(entry => entry.name);
  const manifest = await loadManifest();

  const instance = await WebAssembly.instantiate(module, {});
  const kernel = instance.exports;
  const magic = kernel.unikern_init();
  const abi = kernel.unikern_abi_version();
  const securityMode = kernel.unikern_security_mode();
  const capabilityMask = kernel.unikern_capability_mask();

  fact("Artifact", kernelName);
  fact("SHA-256", sha256);
  fact("ABI", `${abi}${manifest ? ` / expected ${manifest.abi}` : " / manifest missing"}`);
  fact("Boot magic", `0x${magic.toString(16).padStart(8, "0")}`);
  fact("Imports", imports.length ? imports.map(item => item.name).join(", ") : "none");
  fact("Security mode", securityMode === 1 ? "capability, deny by default" : `unknown (${securityMode})`);
  fact("Capability mask", `0x${capabilityMask.toString(16).padStart(8, "0")}`);

  let compromised = false;
  let warning = false;

  if (magic === BOOT_MAGIC) {
    check("Boot magic is valid", "ok");
  } else {
    compromised = true;
    check("Boot magic is invalid", "bad", `received 0x${magic.toString(16)}`);
  }

  const missing = REQUIRED_EXPORTS.filter(exportName => !exports.includes(exportName));
  if (missing.length === 0) {
    check("Required observability exports are present", "ok");
  } else {
    compromised = true;
    check("Required exports are missing", "bad", missing.join(", "));
  }

  if (imports.length === 0) {
    check("Kernel has no external imports", "ok");
  } else {
    compromised = true;
    check("Kernel imports host functions", "bad", imports.map(item => item.name).join(", "));
  }

  if (!manifest) {
    warning = true;
    check("Release manifest is unavailable", "warn", "Integrity cannot be verified.");
  } else {
    if (manifest.sha256) {
      if (manifest.sha256.toLowerCase() === sha256) {
        check("SHA-256 matches the release manifest", "ok");
      } else {
        compromised = true;
        check("SHA-256 does not match the release manifest", "bad", `expected ${manifest.sha256}`);
      }
    } else {
      warning = true;
      check("Release manifest has no expected SHA-256", "warn", "Set sha256 after building the release artifact.");
    }

    if (manifest.abi === abi) {
      check("ABI matches the release manifest", "ok");
    } else {
      compromised = true;
      check("ABI does not match the release manifest", "bad", `expected ${manifest.abi}, received ${abi}`);
    }
  }

  if (securityMode === 1) {
    check("Kernel reports capability mode", "ok");
  } else {
    warning = true;
    check("Kernel reports an unknown security mode", "warn", `mode ${securityMode}`);
  }

  const moduleCount = kernel.unikern_module_count();
  const expectedModules = manifest?.modules || [];
  let moduleMismatch = false;

  for (let index = 0; index < moduleCount; index += 1) {
    const state = kernel.unikern_module_state(index);
    const crashes = kernel.unikern_module_crashes(index);
    const caps = kernel.unikern_module_caps(index);
    const moduleName = readName(kernel, index);
    if (expectedModules[index] && expectedModules[index] !== moduleName) moduleMismatch = true;

    const row = document.createElement("tr");
    for (const value of [index + 1, STATE_NAMES[state] || `unknown (${state})`, crashes, `0x${caps.toString(16).padStart(4, "0")}`, moduleName]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    modulesNode.append(row);
  }

  if (moduleCount === 0) {
    emptyRow(modulesNode, 5, "No modules registered.");
    warning = true;
    check("Module registry is empty", "warn");
  } else if (expectedModules.length && moduleCount !== expectedModules.length) {
    warning = true;
    check("Module count differs from the manifest", "warn", `expected ${expectedModules.length}, received ${moduleCount}`);
  } else if (moduleMismatch) {
    warning = true;
    check("Module names differ from the manifest", "warn");
  } else {
    check("Module registry matches expectations", "ok");
  }

  const eventCount = kernel.unikern_event_count();
  for (let index = 0; index < eventCount; index += 1) {
    const moduleId = kernel.unikern_event_module(index);
    const code = kernel.unikern_event_code(index);
    const row = document.createElement("tr");
    for (const value of [index, moduleId, code, EVENT_NAMES[code] || "unknown"]) {
      const cell = document.createElement("td");
      cell.textContent = value;
      row.append(cell);
    }
    eventsNode.append(row);
  }

  if (eventCount === 0) emptyRow(eventsNode, 4, "No events recorded yet.");

  if (compromised) {
    verdictNode.className = "badge compromised";
    verdictNode.textContent = "compromised";
  } else if (warning) {
    verdictNode.className = "badge warning";
    verdictNode.textContent = "warning";
  } else {
    verdictNode.className = "badge healthy";
    verdictNode.textContent = "healthy";
  }
}

main().catch(error => {
  verdictNode.className = "badge compromised";
  verdictNode.textContent = "failed";
  check("Task Manager could not inspect the kernel", "bad", error.message);
});
