export const BOOT_MAGIC = 0x554e494b;
export const EXPECTED_ABI = 4;
export const EXPECTED_KERNEL_VERSION = "0.7.0";
export const EXPECTED_KERNEL_SHA256 = "0f71eef407003102cab8945137f3aaa763fc6bcf31ef206edbf4d226c497260b";
export const MAX_MODULES = 64;
export const MAX_RETAINED_EVENTS = 32;
export const MAX_SNAPSHOT_AGE_MS = 5000;
export const MAX_MODULE_NAME_BYTES = 64;
export const ATTESTATION_STATES = ["attested", "unsigned", "mismatched", "unknown"];

const HASH_PATTERN = /^[a-f0-9]{64}$/;
const VERSION_PATTERN = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
const COMMIT_PATTERN = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;

export const REQUIRED_EXPORTS = [
  "memory",
  "unikern_init",
  "unikern_is_booted",
  "unikern_tick",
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
  "unikern_ipc_depth",
  "unikern_ipc_sent",
  "unikern_ipc_dropped",
  "unikern_ipc_denied",
  "unikern_ipc_received",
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
  } else if (manifest.version !== EXPECTED_KERNEL_VERSION) {
    problems.push(`manifest version must be ${EXPECTED_KERNEL_VERSION}`);
  }
  if (manifest.abi !== EXPECTED_ABI) {
    problems.push(`manifest ABI must be ${EXPECTED_ABI}`);
  }
  if (typeof manifest.sha256 !== "string") {
    problems.push("manifest sha256 is missing");
  } else if (manifest.sha256 !== "" && !/^[0-9a-f]{64}$/i.test(manifest.sha256)) {
    problems.push("manifest sha256 is not a SHA-256 hex digest");
  } else if (manifest.sha256 && manifest.sha256.toLowerCase() !== EXPECTED_KERNEL_SHA256) {
    problems.push("manifest SHA-256 does not match the Task Manager pin");
  }
  if (!Array.isArray(manifest.modules) || manifest.modules.some(name => typeof name !== "string")) {
    problems.push("manifest modules must be an array of names");
  }
  if (!manifest.bootloader || manifest.bootloader.kernel !== "unikern.wasm") {
    problems.push("bootloader kernel must be unikern.wasm");
  }
  return problems;
}

function validBundlePath(value) {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    !value.includes("\\") &&
    !value.startsWith("/") &&
    value.split("/").every(part => part !== "" && part !== "." && part !== "..")
  );
}

export function validateReleaseManifest(manifest) {
  const problems = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return ["release manifest is missing or not an object"];
  }
  if (manifest.manifestVersion !== 1) {
    problems.push("release manifest version must be 1");
  }
  if (typeof manifest.unikernVersion !== "string" || !VERSION_PATTERN.test(manifest.unikernVersion)) {
    problems.push("UniKern version is invalid");
  }
  if (!Number.isSafeInteger(manifest.abiVersion) || manifest.abiVersion < 1) {
    problems.push("ABI version is invalid");
  }
  if (typeof manifest.sourceCommit !== "string" || !COMMIT_PATTERN.test(manifest.sourceCommit)) {
    problems.push("source commit is invalid");
  }
  if (
    manifest.artifact?.name !== "unikern.wasm" ||
    typeof manifest.artifact.sha256 !== "string" ||
    !HASH_PATTERN.test(manifest.artifact.sha256)
  ) {
    problems.push("canonical artifact entry is invalid");
  }

  if (!Array.isArray(manifest.moduleManifests) || manifest.moduleManifests.length === 0) {
    problems.push("module manifest hashes are required");
  } else {
    const paths = [];
    for (const entry of manifest.moduleManifests) {
      if (
        !validBundlePath(entry?.path) ||
        !entry.path.startsWith("modules/") ||
        !entry.path.endsWith(".manifest.json") ||
        typeof entry.sha256 !== "string" ||
        !HASH_PATTERN.test(entry.sha256)
      ) {
        problems.push(`module manifest entry is invalid: ${entry?.path ?? "unknown"}`);
        continue;
      }
      paths.push(entry.path);
    }
    if (new Set(paths).size !== paths.length) {
      problems.push("module manifest paths are duplicated");
    }
  }

  const bundle = manifest.bundle;
  if (
    !bundle ||
    typeof bundle.name !== "string" ||
    bundle.name.length === 0 ||
    bundle.name.includes("/") ||
    bundle.name.includes("\\") ||
    bundle.name === "." ||
    bundle.name === ".." ||
    typeof bundle.sha256 !== "string" ||
    !HASH_PATTERN.test(bundle.sha256) ||
    !Array.isArray(bundle.contents)
  ) {
    problems.push("bundle entry is invalid");
  } else {
    const paths = [];
    for (const entry of bundle.contents) {
      if (
        !validBundlePath(entry?.path) ||
        typeof entry.sha256 !== "string" ||
        !HASH_PATTERN.test(entry.sha256)
      ) {
        problems.push(`bundle content entry is invalid: ${entry?.path ?? "unknown"}`);
        continue;
      }
      paths.push(entry.path);
    }
    if (new Set(paths).size !== paths.length) {
      problems.push("bundle content paths are duplicated");
    }

    const artifact = bundle.contents.find(entry => entry?.path === "unikern.wasm");
    if (manifest.artifact?.sha256 && artifact?.sha256 !== manifest.artifact.sha256) {
      problems.push("bundle does not bind the canonical artifact hash");
    }
    const bundledModules = bundle.contents
      .filter(entry =>
        typeof entry?.path === "string" &&
        entry.path.startsWith("modules/") &&
        entry.path.endsWith(".manifest.json"))
      .map(({ path, sha256 }) => ({ path, sha256 }))
      .sort((left, right) => left.path.localeCompare(right.path));
    const declaredModules = Array.isArray(manifest.moduleManifests)
      ? manifest.moduleManifests
        .map(entry => ({ path: entry?.path, sha256: entry?.sha256 }))
        .sort((left, right) => String(left.path).localeCompare(String(right.path)))
      : [];
    if (JSON.stringify(bundledModules) !== JSON.stringify(declaredModules)) {
      problems.push("module manifest hashes do not match bundle contents");
    }
  }

  if (
    typeof manifest.buildWorkflow?.ref !== "string" ||
    manifest.buildWorkflow.ref.length === 0 ||
    typeof manifest.buildWorkflow.runId !== "string" ||
    !/^\d+$/.test(manifest.buildWorkflow.runId)
  ) {
    problems.push("build workflow identity is invalid");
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
 * safety, behavioural health and attestation. Attestation is only accepted
 * from a trusted verifier; the browser application does not verify GitHub
 * provenance itself.
 */
export function evaluateChecks(facts) {
  const checks = [];
  let compromised = false;
  let warning = false;
  let integrityMismatch = false;

  const bad = (category, label, detail) => {
    compromised = true;
    if (category === "integrity") integrityMismatch = true;
    addCheck(checks, category, label, "bad", detail);
  };
  const warn = (category, label, detail) => {
    warning = true;
    addCheck(checks, category, label, "warn", detail);
  };
  const ok = (category, label, detail = "") => addCheck(checks, category, label, "ok", detail);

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
    bad("integrity", "Pinned manifest is malformed", manifestProblems.join("; "));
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

  if (typeof facts.sha256 !== "string") {
    warn("integrity", "Artifact SHA-256 is unavailable");
  } else if (facts.sha256 === EXPECTED_KERNEL_SHA256) {
    ok("integrity", "Artifact SHA-256 matches the Task Manager pin");
  } else {
    bad(
      "integrity",
      "Artifact SHA-256 does not match the Task Manager pin",
      `expected ${EXPECTED_KERNEL_SHA256}`,
    );
  }

  const releaseManifest = facts.releaseManifest;
  const releaseManifestProblems = facts.releaseManifestProblems || [];
  if (facts.releaseManifestError) {
    bad("integrity", "Release manifest could not be parsed", facts.releaseManifestError);
  } else if (!releaseManifest) {
    warn("integrity", "UniKern release manifest is unavailable", "Release metadata cannot be verified.");
  } else if (releaseManifestProblems.length) {
    bad("integrity", "UniKern release manifest is malformed", releaseManifestProblems.join("; "));
  } else {
    if (facts.manifest && releaseManifest.unikernVersion !== facts.manifest.version) {
      bad("integrity", "UniKern version does not match the pin", `expected ${facts.manifest.version}`);
    }
    if (facts.manifest && releaseManifest.abiVersion !== facts.manifest.abi) {
      bad("integrity", "Release ABI does not match the pin", `expected ABI ${facts.manifest.abi}`);
    }
    if (facts.kernelName !== undefined && releaseManifest.artifact.name !== facts.kernelName) {
      bad("integrity", "Artifact name does not match the release manifest", `expected ${releaseManifest.artifact.name}`);
    }
    if (releaseManifest.artifact.sha256 !== facts.sha256) {
      bad("integrity", "Artifact hash does not match the release manifest", `expected ${releaseManifest.artifact.sha256}`);
    }
    if (
      facts.manifest?.sha256 &&
      releaseManifest.artifact.sha256 !== facts.manifest.sha256.toLowerCase()
    ) {
      bad("integrity", "Release manifest hash does not match the pinned hash", `expected ${facts.manifest.sha256}`);
    }

    if (facts.bundleFileHashes) {
      let unavailableFiles = 0;
      for (const [path, actualHash] of Object.entries(facts.bundleFileHashes)) {
        const entry = releaseManifest.bundle.contents.find(content => content.path === path);
        if (!entry) {
          bad("integrity", "Unlisted bundle content was supplied", path);
          continue;
        }
        if (typeof actualHash !== "string") {
          unavailableFiles += 1;
        } else if (actualHash !== entry.sha256) {
          bad("integrity", "Bundle content hash does not match", entry.path);
        }
      }
      if (unavailableFiles) {
        warn(
          "integrity",
          "Some bundle files are unavailable",
          `${unavailableFiles} listed files could not be checked.`,
        );
      }
    }
    if (facts.bundleArchiveSha256 !== undefined) {
      if (facts.bundleArchiveSha256 === null) {
        warn("integrity", "Web bundle archive is unavailable");
      } else if (facts.bundleArchiveSha256 !== releaseManifest.bundle.sha256) {
        bad("integrity", "Web bundle archive hash does not match", `expected ${releaseManifest.bundle.sha256}`);
      }
    }
  }

  if (facts.abi === EXPECTED_ABI) {
    ok("structural", "ABI matches the Task Manager", `ABI ${facts.abi}`);
  } else if (facts.abi !== undefined) {
    bad("structural", "ABI does not match the Task Manager", `expected ${EXPECTED_ABI}, received ${facts.abi}`);
  }

  if (facts.manifest && facts.abi !== undefined && facts.manifest.abi !== facts.abi) {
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

  if (!("liveSnapshot" in facts)) {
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
  }

  if ("liveSnapshot" in facts) {
    const snapshot = facts.liveSnapshot;
    const receivedAt = facts.liveSnapshotReceivedAt;
    const now = facts.now ?? Date.now();
    if (!snapshot) {
      warn(
        "behaviour",
        "Live kernel snapshot is unavailable",
        "Showing artifact-only checks; behavioural health is unknown.",
      );
    } else if (
      !Number.isFinite(receivedAt) ||
      !Number.isFinite(now) ||
      now < receivedAt ||
      now - receivedAt > (facts.maxSnapshotAgeMs ?? MAX_SNAPSHOT_AGE_MS)
    ) {
      warn(
        "behaviour",
        "Live kernel snapshot is stale",
        "Showing artifact-only checks; behavioural health is unknown.",
      );
    } else if (
      snapshot.protocol !== 1 ||
      !snapshot.kernel ||
      !Array.isArray(snapshot.modules) ||
      !Array.isArray(snapshot.principals) ||
      !snapshot.events ||
      !snapshot.ipc
    ) {
      warn("behaviour", "Live kernel snapshot is invalid", "Behavioural health is unknown.");
    } else {
      ok(
        "behaviour",
        "Live host snapshot is fresh",
        `received ${Math.max(0, Math.floor(now - receivedAt))} ms ago`,
      );
      if (snapshot.kernel.version !== EXPECTED_KERNEL_VERSION) {
        warn(
          "behaviour",
          "Live host reports an unexpected kernel version",
          `expected ${EXPECTED_KERNEL_VERSION}, received ${String(snapshot.kernel.version)}`,
        );
      }
      if (snapshot.kernel.abi !== EXPECTED_ABI) {
        warn(
          "behaviour",
          "Live host reports an unexpected ABI",
          `expected ${EXPECTED_ABI}, received ${String(snapshot.kernel.abi)}`,
        );
      }
      if (snapshot.kernel.bootState !== "running") {
        warn("behaviour", "Live kernel is not running", `state ${String(snapshot.kernel.bootState)}`);
      }
      if (snapshot.securityMode === 1) {
        ok("behaviour", "Live kernel reports capability mode");
      } else {
        warn("behaviour", "Live kernel reports an unknown security mode", `mode ${String(snapshot.securityMode)}`);
      }

      if (snapshot.modules.length > MAX_MODULES) {
        warn("behaviour", "Live module count is out of bounds", `received ${snapshot.modules.length}`);
      } else if (snapshot.modules.some(module =>
        !module ||
        typeof module.name !== "string" ||
        !STATE_NAMES.includes(module.state) ||
        !Number.isSafeInteger(module.crashes) ||
        module.crashes < 0 ||
        !Array.isArray(module.capabilities) ||
        module.capabilities.some(capability => typeof capability !== "string") ||
        typeof module.startable !== "boolean")) {
        warn("behaviour", "Live module data is invalid");
      } else {
        const expectedModules = facts.manifest?.modules || [];
        if (
          expectedModules.length &&
          (snapshot.modules.length !== expectedModules.length ||
            snapshot.modules.some((module, index) => module.name !== expectedModules[index]))
        ) {
          warn("behaviour", "Live module registry differs from the manifest");
        }
        const crashes = snapshot.modules.reduce(
          (total, module) => total + module.crashes,
          0,
        );
        if (crashes > 0 || snapshot.modules.some(module => module.state === "crashed")) {
          warn("behaviour", "Live modules report crashes", `${crashes} total crashes`);
        }
        if (snapshot.modules.some(module =>
          Array.isArray(module.capabilities) && module.capabilities.includes("module"))) {
          bad("behaviour", "A live module reports module-control capability");
        }
      }

      const counters = ["sent", "received", "dropped", "denied", "depth"];
      if (counters.every(name => Number.isSafeInteger(snapshot.ipc[name]) && snapshot.ipc[name] >= 0)) {
        ok("behaviour", "Live IPC counters received", counters
          .map(name => `${name} ${snapshot.ipc[name]}`)
          .join(", "));
      } else {
        warn("behaviour", "Live IPC counters are invalid");
      }
      if (
        !Number.isSafeInteger(snapshot.events.retained) ||
        snapshot.events.retained < 0 ||
        snapshot.events.retained > MAX_RETAINED_EVENTS ||
        !Number.isSafeInteger(snapshot.events.total) ||
        snapshot.events.total < snapshot.events.retained ||
        !Number.isSafeInteger(snapshot.events.oldestSequence) ||
        snapshot.events.oldestSequence < 0 ||
        !Array.isArray(snapshot.events.entries) ||
        snapshot.events.entries.length !== snapshot.events.retained ||
        snapshot.events.entries.some(entry =>
          !entry ||
          !Number.isSafeInteger(entry.sequence) ||
          !Number.isSafeInteger(entry.moduleId) ||
          !STATE_NAMES.includes(entry.state))
      ) {
        warn("behaviour", "Live event ring is invalid");
      } else if (snapshot.events.oldestSequence > 0) {
        warn(
          "behaviour",
          "Live event log has been truncated",
          `oldest retained sequence is ${snapshot.events.oldestSequence}`,
        );
      }
    }
  }

  let attestationState = facts.attestationState;
  if (!ATTESTATION_STATES.includes(attestationState)) {
    attestationState = releaseManifest
      ? "unknown"
      : facts.releaseManifestStatus === "error"
        ? "unknown"
        : "unsigned";
  }
  if (integrityMismatch) attestationState = "mismatched";

  if (attestationState === "attested") {
    ok("attestation", "Attestation verified", "A trusted verifier confirmed the release provenance.");
  } else if (attestationState === "mismatched") {
    bad("attestation", "Attestation or release binding mismatched");
  } else if (attestationState === "unsigned") {
    warn("attestation", "Release has no manifest", "Attestation cannot be verified without release metadata.");
  } else {
    warn(
      "attestation",
      "Attestation is unknown",
      "This browser Task Manager does not verify GitHub build provenance.",
    );
  }

  const verdict = compromised ? "compromised" : warning ? "warning" : "healthy";
  return {
    verdict,
    verdictLabel: verdict === "healthy" ? "healthy (attested)" : verdict,
    attestationState,
    checks,
  };
}
