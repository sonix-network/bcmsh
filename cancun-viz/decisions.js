/* Transport and rendering for the Rust forwarding trace. */
window.TD3_DECISIONS = (() => {
  "use strict";

  let wasm;
  let packet;
  let message = "";
  let stock;
  let downloadUrl;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function read(ptr, length) {
    return decoder.decode(new Uint8Array(wasm.memory.buffer, ptr, length));
  }

  function invoke(bytes, fn) {
    const ptr = wasm.alloc(bytes.length);
    try {
      new Uint8Array(wasm.memory.buffer, ptr, bytes.length).set(bytes);
      if (fn(ptr, bytes.length) < 0) {
        throw new Error(read(wasm.last_error_ptr(), wasm.last_error_len()));
      }
    } finally {
      wasm.dealloc(ptr, bytes.length);
    }
  }

  function load(text) {
    const bytes = encoder.encode(text);
    invoke(bytes, wasm.load_decision_state);
    const {schema, source} = JSON.parse(text);
    const description = document.getElementById("decision-source");
    description.textContent = source?.run
      ? `${source.run} · ${source.first_seq}–${source.last_seq} · journal SHA-256 ${source.journal_sha256}`
      : "Stock Cancun initialization";
    const link = document.getElementById("decision-export");
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = schema === "td3-flex-guest-state-v1"
      ? URL.createObjectURL(new Blob([bytes], {type: "application/json"})) : null;
    if (downloadUrl) link.href = downloadUrl;
    else link.removeAttribute("href");
    link.hidden = !downloadUrl;
    message = "";
  }

  function append(parent, tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    parent.append(node);
    return node;
  }

  function render() {
    const panel = document.getElementById("decision-trace");
    panel.replaceChildren();
    if (!wasm || message) {
      panel.textContent = message;
      return;
    }
    try {
      const field = document.getElementById("decision-port");
      if (!field.value || !field.checkValidity()) throw new Error("Choose a logical ingress port from 1 to 130.");
      invoke(packet(), (ptr, length) => wasm.trace_decision_packet(ptr, length, Number(field.value)));
      const trace = JSON.parse(read(wasm.result_ptr(), wasm.result_len()));
      const ports = trace.egress.map(copy => copy.port);
      append(panel, "p", `${trace.disposition}${ports.length ? ` · egress ${ports.join(", ")}` : ""}${trace.cpu_copy ? ` · CPU copy (${trace.cpu_copy.reason})` : ""}`);
      for (const step of trace.steps) {
        const row = step.table ? ` · ${step.table}${step.index == null ? "" : `[${step.index}]`}` : "";
        // Display only: the Rust step already carries these values.
        const extra = (step.hash ? ` · hash ${step.hash}, rotated ${step.rotated}` : "")
          + (step.member == null ? "" : ` · member ${step.member} of ${step.members}`)
          + (step.stage === "L3 ECMP" && step.reason ? ` · ${step.reason}` : "");
        const details = append(panel, "details", "");
        append(details, "summary", `${step.stage} · ${step.outcome}${row}${extra}`);
        append(details, "pre", JSON.stringify(step, null, 2));
      }
      if (trace.diagnostics.length) {
        const details = append(panel, "details", "");
        details.open = trace.disposition === "undecidable";
        append(details, "summary", "Model diagnostics");
        const list = append(details, "ul", "");
        for (const reason of trace.diagnostics) append(list, "li", reason);
      }
    } catch (error) {
      panel.textContent = error.message;
    }
  }

  function setup(exports, stockState, currentPacket) {
    wasm = exports;
    packet = currentPacket;
    stock = JSON.stringify(stockState);
    try {
      load(stock);
    } catch (error) {
      message = error.message;
    }
    document.getElementById("decision-port").addEventListener("change", render);
    const status = document.getElementById("decision-import-status");
    async function importFile(event, importer) {
      const file = event.target.files[0];
      if (!file) return;
      status.textContent = `Reading ${file.name}…`;
      try {
        await importer(file);
        render();
        status.textContent = `Loaded ${file.name}`;
      } catch (error) {
        status.textContent = error.message;
      } finally {
        event.target.value = "";
      }
    }
    document.getElementById("decision-state-file").addEventListener("change", event =>
      importFile(event, async file => load(await file.text())));
    document.getElementById("decision-log").addEventListener("change", event => importFile(event, async file => {
      const run = document.getElementById("decision-run").value.trim();
      const through = document.getElementById("decision-through");
      if (!run || !through.checkValidity()) throw new Error("Enter a run name and an optional positive integer sequence.");
      const log = file.name.endsWith(".gz")
        ? await new Response(file.stream().pipeThrough(new DecompressionStream("gzip"))).text()
        : await file.text();
      invoke(encoder.encode(log), (logPtr, logLength) => {
        invoke(encoder.encode(run), (runPtr, runLength) =>
          wasm.export_guest_state(logPtr, logLength, runPtr, runLength, BigInt(through.value || 0)));
      });
      load(read(wasm.result_ptr(), wasm.result_len()));
    }));
    document.getElementById("decision-reset").addEventListener("click", () => {
      try {
        load(stock);
        render();
        status.textContent = "";
      } catch (error) {
        status.textContent = error.message;
      }
    });
  }

  return { setup, render };
})();
