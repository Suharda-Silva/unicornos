export const BOOT_MAGIC = 0x554e494b;
export const EXPECTED_ABI = 4;
export const MAX_MODULES = 64;
export const MAX_RETAINED_EVENTS = 32;
export const MAX_MODULE_NAME_BYTES = 64;

export const REQUIRED_EXPORTS = [
  "memory",
  "unikern_init",
  "unikern_is_booted",
  "unikern_abi_version",
  "unikern_module_count",
  "unikern_module_id",
  "unikern_module_state",
  "unikern_module_crashes",
  "unikern_module_caps",
  "unikern_module_startable",
  "unikern_module_name_ptr",
  "unikern_module_name_len",
  "unikern_event_count",
  "unikern_event_total",
  "unikern_event_oldest_sequence",
  "unikern_event_sequence",
  "unikern_event_module",
  "unikern_event_code",
  "unikern_security_mode",
  "unikern_capability_mask",
];

export const STATE_NAMES = ["stopped", "running", "crashed", "starting", "stopping", "suspended"];
export const EVENT_NAMES = STATE_NAMES;

export function unsigned(value) {
  return value >>> 0;
}

export function validateManifest(manifest) {
  const problems = [];
  if (!manifest || typeof manifest !== "object") {
    return ["manifest is missing or not an object"];
  }
  if (typeof manifest.version !== "string" || manifest.version.length === 0) {
    problems.push("manifest version is missing");
  }
  if (manifest.abi !== EXPECTED_ABI) {
    problems.push(`manifest ABI must be ${EXPECTED_ABI}`);
  }
  if (typeof manifest.sha256 !== "string") {
    problems.push("manifest sha256 is missing");
  } else if (manifest.sha256 !== "" && !/^[0-9a-f]{64}$/i.test(manifest.sha256)) {
    problems.push("manifest sha256 is not a SHA-256 hex digest");
  }
  if (!Array.isArray(manifest.modules) || manifest.modules.some(name => typeof name !== "string")) {
    problems.push("manifest modules must be an array of names");
  }
  if (!manifest.bootloader || manifest.bootloader.kernel !== "unikern.wasm") {
    problems.push("bootloader kernel must be unikern.wasm");
  }
  return problems;
}

function addCheck(checks, category, label, level, detail = "") {
  checks.push({ category, label, level, detail });
}

/**
 * Evaluate Task Manager evidence without touching the DOM or a kernel.
 *
 * Verdict language is deliberately separated into integrity, structural
 * safety, behavioural health and attestation. A healthy verdict means the
 * artifact checks passed. It never means the browser or host is proven
 * uncompromised, and attestation remains absent until signed manifests land.
 */
export function evaluateChecks(facts) {
  const checks = [];
  let compromised = false;
  let warning = false;

  const bad = (category, label, detail) => {
    compromised = true;
    addCheck(checks, category, label, "bad", detail);
  };
  const warn = (category, label, detail) => {
    warning = true;
    addCheck(checks, category, label, "warn", detail);
  };
  const ok = (category, label, detail = "") => addCheck(checks, category, label, "ok", detail);
  const info = (category, label, detail = "") => addCheck(checks, category, label, "info", detail);

  if (facts.missingExports?.length) {
    bad("structural", "Required exports are missing", facts.missingExports.join(", "));
  } else {
    ok("structural", "Required observability exports are present");
  }

  if (facts.imports?.length) {
    bad("structural", "Kernel imports host functions", facts.imports.join(", "));
  } else {
    ok("structural", "Kernel has no external imports");
  }

  if (facts.magic === BOOT_MAGIC) {
    ok("structural", "Boot magic is valid");
  } else if (facts.magic !== undefined) {
    bad("structural", "Boot magic is invalid", `received 0x${unsigned(facts.magic).toString(16)}`);
  }

  const manifestProblems = facts.manifestProblems || [];
  if (!facts.manifest) {
    warn("integrity", "Release manifest is unavailable", "Integrity cannot be verified.");
  } else if (manifestProblems.length) {
    warn("integrity", "Release manifest is malformed", manifestProblems.join("; "));
  } else if (!facts.manifest.sha256) {
    warn(
      "integrity",
      "Release manifest has no expected SHA-256",
      "An unconfigured hash can never produce a verified healthy verdict.",
    );
  } else if (facts.manifest.sha256.toLowerCase() === facts.sha256) {
    ok("integrity", "SHA-256 matches the release manifest");
  } else {
    bad(
      "integrity",
      "SHA-256 does not match the release manifest",
      `expected ${facts.manifest.sha256}`,
    );
  }

  if (facts.abi === EXPECTED_ABI) {
    ok("structural", "ABI matches the Task Manager", `ABI ${facts.abi}`);
  } else if (facts.abi !== undefined) {
    bad("structural", "ABI does not match the Task Manager", `expected ${EXPECTED_ABI}, received ${facts.abi}`);
  }

  if (facts.manifest && facts.manifest.abi !== facts.abi) {
    bad(
      "integrity",
      "ABI does not match the release manifest",
      `expected ${facts.manifest.abi}, received ${facts.abi}`,
    );
  }

  if (facts.securityMode === 1) {
    ok("behaviour", "Kernel reports capability mode");
  } else if (facts.securityMode !== undefined) {
    warn("behaviour", "Kernel reports an unknown security mode", `mode ${facts.securityMode}`);
  }

  const modules = facts.modules || [];
  const expectedModules = facts.manifest?.modules || [];
  if (facts.moduleCount !== undefined && facts.moduleCount > MAX_MODULES) {
    bad("behaviour", "Module count is out of bounds", `received ${facts.moduleCount}`);
  } else if (modules.length === 0) {
    warn("behaviour", "Module registry is empty");
  } else if (expectedModules.length && modules.length !== expectedModules.length) {
    warn(
      "behaviour",
      "Module count differs from the manifest",
      `expected ${expectedModules.length}, received ${modules.length}`,
    );
  } else if (modules.some((module, index) => expectedModules[index] !== module.name)) {
    warn("behaviour", "Module names differ from the manifest");
  } else {
    ok("behaviour", "Module registry matches expectations");
  }

  if (modules.some(module => module.state < 0 || module.state >= STATE_NAMES.length)) {
    bad("behaviour", "Module state is out of bounds");
  }
  if (modules.some(module => (module.capabilities & 32) !== 0)) {
    bad("behaviour", "A module holds module-control capability");
  }

  if (facts.eventCount !== undefined && facts.eventCount > MAX_RETAINED_EVENTS) {
    bad("behaviour", "Retained event count is out of bounds", `received ${facts.eventCount}`);
  }
  if (facts.oldestEventSequence > 0) {
    warn(
      "behaviour",
      "Event log has been truncated",
      `oldest retained sequence is ${facts.oldestEventSequence}`,
    );
  }

  info(
    "attestation",
    "Attestation is not present yet",
    "Signed release manifests arrive in v0.3.2. This verdict covers artifact integrity, structure and reported behaviour only.",
  );

  const verdict = compromised ? "compromised" : warning ? "warning" : "healthy";
  return {
    verdict,
    verdictLabel: verdict === "healthy" ? "healthy (unattested)" : verdict,
    checks,
  };
}
