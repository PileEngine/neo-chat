import { HTML_RUNTIME_LIMITS } from "./runtimeLimits";

export const INTELLIGENT_UI_SANDBOX_PATH = "/intelligent-ui/sandbox";
const cdns =
  "https://cdn.jsdelivr.net/npm/ https://cdnjs.cloudflare.com/ajax/libs/ https://unpkg.com";
export const INTELLIGENT_UI_SANDBOX_CSP = [
  "default-src 'none'",
  `script-src 'unsafe-inline' 'unsafe-eval' blob: ${cdns}`, "script-src-attr 'unsafe-inline'", `style-src 'unsafe-inline' ${cdns} https://fonts.googleapis.com`,
  "img-src data: https:",
  "connect-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
  "font-src data: https:",
  "media-src data: https:",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
  "frame-ancestors 'self'",
  "sandbox allow-scripts allow-forms",
].join("; ");

/**
 * Pure JS string literal instead of Function.prototype.toString().
 * Prevents bundlers (OpenNext/esbuild/SWC) from injecting outer module-scoped
 * helper references (e.g. minified `e`) that throw ReferenceError in the browser.
 */
const SANDBOX_RUNTIME_PREFIX = String.raw`(function(prepare, createGuards, limits) {
  let connected = false;
  window.addEventListener("message", (event) => {
    if (
      connected ||
      event.source !== window.parent ||
      event.data?.type !== "intelligent-ui-connect" ||
      !event.ports[0]
    )
      return;
    connected = true;
    const port = event.ports[0];
    const post = port.postMessage.bind(port);
    const guards = createGuards(limits);
    const identity = event.data.identity;
    let started = false;
    let stopped = false;
    let gesture = null;
    let usedGesture = false;
    let eligibleGesture = false;
    const eventPhase = Function.prototype.call.bind(
      Object.getOwnPropertyDescriptor(Event.prototype, "eventPhase").get
    );
    const closest = Function.prototype.call.bind(Element.prototype.closest);
    let sequence = 0;
    let resizeTask;
    let startupTimer;
    let updateTask;
    const updates = new Map();
    let observer;
    const requests = new Map();
    const cleanups = new Set();
    const send = (type, value) => {
      if (!stopped) post({ type, identity, value });
    };
    const flushUpdates = () => {
      clearTimeout(updateTask);
      updateTask = undefined;
      for (const [type, value] of updates) send(type, value);
      updates.clear();
    };
    const update = (type, value) => {
      if (stopped) return;
      try {
        const clean =
          type === "state"
            ? guards.state(value)
            : type === "height"
              ? guards.height(value)
              : guards.text(
                  value,
                  type === "snapshot"
                    ? limits.snapshotBytes
                    : limits.summaryBytes
                );
        updates.delete(type);
        updates.set(type, clean);
        updateTask ??= setTimeout(flushUpdates, limits.updateMs);
      } catch {
        fail("invalid_update");
      }
    };
    const environment = (value) => {
      if (!value || typeof value !== "object") return;
      const style = document.documentElement.style;
      style.colorScheme = value.colorScheme;
      style.color = value.color;
      style.fontFamily = value.fontFamily;
      style.fontSize = value.fontSize;
      style.lineHeight = value.lineHeight;
      for (const [name, token] of Object.entries(value.variables || {}))
        if (name.startsWith("--")) style.setProperty(name, token);
    };
    const stop = () => {
      stopped = true;
      clearTimeout(startupTimer);
      clearTimeout(resizeTask);
      clearTimeout(updateTask);
      updates.clear();
      observer?.disconnect();
      for (const cleanup of cleanups) cleanup();
      for (const resolve of requests.values())
        resolve({ ok: false, code: "inactive" });
      requests.clear();
    };
    const fail = (code, error) => {
      if (stopped) return;
      try {
        flushUpdates();
        send("error", {
          code,
          name: error?.error?.name || "Error",
          file: error?.filename?.split(/[?#]/)[0],
          line: error?.lineno,
          column: error?.colno,
          stack:
            typeof error?.error?.stack === "string"
              ? error.error.stack
                  .split("\n")
                  .slice(1, 9)
                  .map((line) =>
                    line.replace(
                      /https?:\/\/[^\s)]+/g,
                      (url) => url.split(/[?#]/)[0]
                    )
                  )
                  .join("\n")
              : undefined,
        });
      } finally {
        stop();
      }
    };
    window.addEventListener("pagehide", stop, { once: true });
    window.addEventListener("error", (error) => fail("script_error", error));
    window.addEventListener("unhandledrejection", () =>
      fail("unhandled_rejection")
    );
    document.addEventListener(
      "keydown",
      (event) => {
        if (event.isTrusted && event.key === "Escape" && started && !stopped)
          send("host-escape", true);
      },
      true
    );
    document.addEventListener(
      "click",
      (click) => {
        gesture = click;
        usedGesture = false;
        eligibleGesture =
          click.isTrusted &&
          click.target instanceof Element &&
          !!closest(click.target, "button[data-neo-ai-action]:not(:disabled)");
        if (click.target instanceof Element && closest(click.target, "a,area"))
          click.preventDefault();
      },
      true
    );
    document.addEventListener(
      "submit",
      (submit) => submit.preventDefault(),
      true
    );
    const root = document.getElementById("intelligent-ui-root");
    const reportHeight = () => {
      if (resizeTask !== undefined || stopped) return;
      resizeTask = setTimeout(() => {
        resizeTask = undefined;
        update("height", Math.ceil(root.getBoundingClientRect().height));
      }, 0);
    };
    const load = (node) =>
      new Promise((resolve, reject) => {
        const finish = (error) => {
          clearTimeout(timer);
          node.onload = null;
          node.onerror = null;
          cleanups.delete(cancel);
          if (error) {
            node.remove();
            reject(error);
          } else resolve();
        };
        const cancel = () => finish(new Error("resource_cancelled"));
        const timer = setTimeout(
          () => finish(new Error("resource_timeout")),
          10000
        );
        cleanups.add(cancel);
        node.onload = () => finish();
        node.onerror = () => finish(new Error("resource_failed"));
        root.appendChild(node);
      });
    port.onmessage = async (message) => {
      if (stopped || message.data?.identity !== identity) return;
      if (message.data.type === "flush-updates") {
        const requestId = message.data.value?.requestId;
        if (typeof requestId !== "string" || requestId.length > 64) return;
        flushUpdates();
        send("updates-flushed", { requestId });
        return;
      }
      if (message.data.type === "environment") {
        environment
