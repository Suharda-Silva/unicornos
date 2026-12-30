import {
  EXPECTED_ABI,
  EXPECTED_KERNEL_SHA256,
  EXPECTED_KERNEL_VERSION,
  MAX_MODULES,
  MAX_RETAINED_EVENTS,
  REQUIRED_EXPORTS,
  evaluateChecks,
  validateManifest,
  validateReleaseManifest,
} from "./verdict.js";
import { MAX_SNAPSHOT_AGE_MS, ObserverClient } from "./observer-client.js";
import { renderPrincipals } from "./live-view.js";

const verdictNode = document.querySelector("#verdict");
const factsNode = document.querySelector("#kernel-facts");
const checksNode = document.querySelector("#checks");
const modulesNode = document.querySelector("#modules");
const eventsNode = document.querySelector("#events");
const ipcNode = document.querySelector("#ipc");
const principalsNode = document.querySelector("#principals");
const truncationNode = document.querySelector("#event-truncation");
const liveEventsNode = document.querySelector("#live-events");

let artifactFacts = {
  imports: [],
  missingExports: [],
  modules: [],
  manifest: null,
};
let inspectionError = "";
let liveSnapshot = null;
let liveSnapshotReceivedAt;
let observerStatus = "connecting";
let observerDetail = "Waiting for the live UniKern host";
const liveEvents = [];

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

function renderRows(body, rows, columns, emptyMessage) {
  body.replaceChildren();
  if (!Array.isArray(rows) || rows.length === 0) {
    emptyRow(body, columns, emptyMessage);
    return;
  }
  for (const values of rows) {
    const row = document.createElement("tr");
    for (const value of values) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    body.append(row);
  }
}

async function digest(bytes) {
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(hash)].map(value => value.toString(16).padStart(2, "0")).join("");
}

async function loadKernel() {
  const response = await fetch("unikern.wasm", { cache: "no-store" });
  if (!response.ok) throw new Error("Pinned kernel artifact unikern.wasm is unavailable");
  return { name: "unikern.wasm", bytes: await response.arrayBuffer() };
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

async function inspectReleaseFiles(releaseManifest, releaseManifestProblems, artifactHash) {
  const bundleFileHashes = {};
  let bundleArchiveSha256 = null;
  if (!releaseManifest || releaseManifestProblems.length) {
    return { bundleArchiveSha256, bundleFileHashes };
  }

  bundleFileHashes["unikern.wasm"] = artifactHash;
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

async function inspectArtifact() {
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
    sha256,
  );
  const module = await WebAssembly.compile(bytes);
  const imports = WebAssembly.Module.imports(module).map(entry => `${entry.module}.${entry.name}`);
  const exports = WebAssembly.Module.exports(module).map(entry => entry.name);
  const missingExports = REQUIRED_EXPORTS.filter(name => !exports.includes(name));

  artifactFacts = {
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
  };
}

function renderSnapshot() {
  modulesNode.replaceChildren();
  eventsNode.replaceChildren();
  ipcNode.replaceChildren();
  factsNode.replaceChildren();
  checksNode.replaceChildren();

  fact("Pinned UniKern", `${EXPECTED_KERNEL_VERSION}, ABI ${EXPECTED_ABI}`);
  fact("Pinned SHA-256", EXPECTED_KERNEL_SHA256);
  fact("Artifact", artifactFacts.kernelName || "unavailable");
  fact("Artifact SHA-256", artifactFacts.sha256 || "unavailable");
  fact("Observer connection", observerStatus);
  fact("Host status", observerDetail);

  const age = liveSnapshotReceivedAt === undefined ? Infinity : Date.now() - liveSnapshotReceivedAt;
  const snapshotFresh = Boolean(
    liveSnapshot && age >= 0 && age <= MAX_SNAPSHOT_AGE_MS,
  );
  fact(
    "Observation scope",
    snapshotFresh
      ? "live host snapshot; host self-report"
      : "artifact-only; live behavioural health unknown",
  );
  if (liveSnapshot?.kernel) {
    fact("Live kernel", `${String(liveSnapshot.kernel.version)} / ABI ${String(liveSnapshot.kernel.abi)}`);
    fact("Boot state", String(liveSnapshot.kernel.bootState));
    fact("Uptime", `${String(liveSnapshot.kernel.uptimeSeconds)} seconds`);
    fact("Snapshot age", Number.isFinite(age) ? `${Math.max(0, Math.floor(age))} ms` : "unknown");

    const modules = Array.isArray(liveSnapshot.modules) ? liveSnapshot.modules : [];
    renderRows(
      modulesNode,
      modules.slice(0, MAX_MODULES).map(module => [
        module?.id ?? "unknown",
        module?.state ?? "unknown",
        module?.crashes ?? "unknown",
        Array.isArray(module?.capabilities) ? module.capabilities.join(", ") || "none" : "unknown",
        module?.startable ? "yes" : "no",
        module?.name ?? "unknown",
      ]),
      6,
      "No modules reported by the live host.",
    );

    const counters = liveSnapshot.ipc || {};
    renderRows(ipcNode, [[
      counters.sent ?? "unknown",
      counters.received ?? "unknown",
      counters.dropped ?? "unknown",
      counters.denied ?? "unknown",
      counters.depth ?? "unknown",
    ]], 5, "IPC counters are unavailable.");

    const eventRing = liveSnapshot.events || {};
    const entries = Array.isArray(eventRing.entries) ? eventRing.entries : [];
    truncationNode.textContent = Number(eventRing.oldestSequence) > 0
      ? `Earlier events have been truncated; oldest retained sequence is ${eventRing.oldestSequence}.`
      : `${eventRing.retained ?? 0} retained of ${eventRing.total ?? 0} total events.`;
    renderRows(
      eventsNode,
      entries.slice(0, MAX_RETAINED_EVENTS).map(entry => [
        entry?.sequence ?? "unknown",
        entry?.moduleId ?? "unknown",
        entry?.state ?? "unknown",
      ]),
      3,
      "No sequenced events reported.",
    );
    renderPrincipals(principalsNode, liveSnapshot.principals);
  } else {
    fact("Live kernel", "unavailable");
    truncationNode.textContent = "";
    emptyRow(modulesNode, 6, "No live snapshot; artifact checks only.");
    emptyRow(eventsNode, 3, "No live snapshot; event ring is unknown.");
    emptyRow(ipcNode, 5, "No live snapshot; IPC counters are unknown.");
    renderPrincipals(principalsNode, []);
  }

  liveEventsNode.replaceChildren();
  if (liveEvents.length === 0) {
    const item = document.createElement("li");
    item.className = "check";
    item.textContent = "No subscribed notifications received.";
    liveEventsNode.append(item);
  } else {
    for (const notification of liveEvents) {
      const item = document.createElement("li");
      item.className = "check";
      item.textContent = notification;
      liveEventsNode.append(item);
    }
  }

  const result = evaluateChecks({
    ...artifactFacts,
    liveSnapshot,
    liveSnapshotReceivedAt,
    now: Date.now(),
  });
  if (inspectionError) {
    result.checks.push({
      category: "structural",
      label: "Task Manager could not inspect the kernel artifact",
      level: "bad",
      detail: inspectionError,
    });
    result.verdict = "compromised";
    result.verdictLabel = "compromised";
  }
  renderVerdict(result);
}

const observer = new ObserverClient({
  onStatus(status, detail) {
    observerStatus = status;
    observerDetail = detail;
    renderSnapshot();
  },
  onSnapshot(snapshot, receivedAt) {
    liveSnapshot = snapshot;
    liveSnapshotReceivedAt = receivedAt;
    observerStatus = "connected";
    renderSnapshot();
  },
  onEvent(event) {
    if (!event || typeof event !== "object") return;
    const details = event.kind === "module-state"
      ? `${event.kind}: ${event.module?.name || "module"} is ${event.module?.state || "unknown"}`
      : `${String(event.kind || "event")}: ${String(event.message || event.moduleId || "")}`.trim();
    liveEvents.push(details);
    if (liveEvents.length > 20) liveEvents.shift();
    renderSnapshot();
  },
});

observer.connect();
window.addEventListener("pagehide", () => observer.dispose(), { once: true });

inspectArtifact()
  .catch(error => {
    inspectionError = error instanceof Error ? error.message : String(error);
  })
  .finally(() => renderSnapshot());

setInterval(() => {
  if (liveSnapshot) renderSnapshot();
}, 500);
