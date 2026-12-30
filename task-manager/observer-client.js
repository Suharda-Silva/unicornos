export const HOST_PROTOCOL_VERSION = 1;
export const MAX_SNAPSHOT_AGE_MS = 5000;

const OBSERVER_MESSAGES = new Set(["connect", "snapshot", "subscribe", "unsubscribe", "disconnect"]);

export class ObserverClient {
  constructor({ onStatus, onSnapshot, onEvent, workerFactory } = {}) {
    this.onStatus = onStatus || (() => {});
    this.onSnapshot = onSnapshot || (() => {});
    this.onEvent = onEvent || (() => {});
    this.workerFactory = workerFactory || (url => {
      if (typeof SharedWorker !== "function") throw new Error("SharedWorker is unavailable");
      return new SharedWorker(url, {
        type: "module",
        name: "unikern-kernel-host",
      });
    });
    this.port = null;
    this.connected = false;
    this.nextRequestId = 1;
    this.snapshotRequests = new Map();
    this.handshakeTimeout = null;
    this.pollTimer = null;
    this.disposed = false;
  }

  connect() {
    try {
      const worker = this.workerFactory(new URL("../kernel-host.js", import.meta.url));
      this.port = worker.port;
      worker.addEventListener?.("error", event => {
        this.fail(`Kernel host failed: ${event.message || event.type}`);
      });
      this.port.addEventListener("message", event => this.receive(event.data));
      this.port.addEventListener("messageerror", () => this.fail("Kernel host sent an unreadable message"));
      this.port.start?.();
      this.#send({ type: "connect", protocol: HOST_PROTOCOL_VERSION, role: "observer" });
      this.handshakeTimeout = setTimeout(() => {
        this.fail("No live UniKern host responded");
      }, 3000);
    } catch (error) {
      this.fail(error instanceof Error ? error.message : String(error));
    }
  }

  #send(message) {
    if (!OBSERVER_MESSAGES.has(message.type)) {
      throw new Error("Observer client only supports read-only protocol messages");
    }
    this.port?.postMessage(message);
  }

  receive(message) {
    if (!message || typeof message !== "object") return;
    if (message.type === "connected") {
      if (
        message.protocol !== HOST_PROTOCOL_VERSION ||
        message.role !== "observer" ||
        this.connected
      ) {
        this.fail("Kernel host returned an invalid observer handshake");
        return;
      }
      clearTimeout(this.handshakeTimeout);
      this.connected = true;
      this.onStatus("connected", "Connected to the live UniKern host");
      this.requestSnapshot();
      this.#send({ type: "subscribe", requestId: this.nextRequestId++ });
      this.pollTimer = setInterval(() => this.requestSnapshot(), 1000);
      return;
    }
    if (message.type === "boot-failed") {
      this.fail(`Live UniKern host could not boot: ${message.message || "unknown error"}`);
      return;
    }
    if (message.type === "response" && this.snapshotRequests.has(message.requestId)) {
      clearTimeout(this.snapshotRequests.get(message.requestId));
      this.snapshotRequests.delete(message.requestId);
      if (message.snapshot) this.onSnapshot(message.snapshot, Date.now());
      return;
    }
    if (message.type === "event") {
      this.onEvent(message.event);
      return;
    }
    if (message.type === "error" || message.type === "rejected") {
      this.fail(`Live UniKern host rejected the observer connection: ${message.message || "unknown error"}`);
    }
  }

  requestSnapshot() {
    if (!this.connected || this.disposed || this.snapshotRequests.size) return;
    const requestId = this.nextRequestId++;
    this.snapshotRequests.set(requestId, setTimeout(() => {
      this.snapshotRequests.delete(requestId);
    }, 3000));
    this.#send({ type: "snapshot", requestId });
  }

  fail(message) {
    if (this.disposed) return;
    clearTimeout(this.handshakeTimeout);
    clearInterval(this.pollTimer);
    for (const timeout of this.snapshotRequests.values()) clearTimeout(timeout);
    this.snapshotRequests.clear();
    this.onStatus("unavailable", message);
    this.closePort();
  }

  closePort() {
    if (!this.port) return;
    if (this.connected) this.#send({ type: "disconnect" });
    this.port.close?.();
    this.port = null;
    this.connected = false;
  }

  dispose() {
    this.disposed = true;
    clearTimeout(this.handshakeTimeout);
    clearInterval(this.pollTimer);
    for (const timeout of this.snapshotRequests.values()) clearTimeout(timeout);
    this.snapshotRequests.clear();
    this.closePort();
  }
}
