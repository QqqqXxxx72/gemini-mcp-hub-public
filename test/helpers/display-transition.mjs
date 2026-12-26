import assert from "node:assert/strict";
import { canTransitionDisplay, supportsTopLayerExit } from "../../public/console-api.js";

// One module instance, many documents. Run in a child so mock globals never escape.
globalThis.window = { CSS: { supports: () => true } };
const attached = new Set();
function mount(supported, failAt = 0) {
  const doc = {
    reads: 0,
    inserts: 0,
    body: { appendChild(node) { attached.add(node); doc.inserts++; } },
    createElement() {
      return {
        style: { setProperty(k, v) { this[k] = v; } },
        remove() { attached.delete(this); },
      };
    },
    activate() {
      globalThis.document = doc;
      globalThis.getComputedStyle = node => {
        assert.ok(attached.has(node));
        if (++doc.reads === failAt) throw new Error("style unavailable");
        return { display: node.style.display === "none" && !supported ? "none" : "block" };
      };
    },
  };
  doc.activate();
  return doc;
}

for (const failAt of [1, 2]) {
  const doc = mount(true, failAt);
  assert.equal(supportsTopLayerExit(), false);
  assert.equal(attached.size, 0);
  assert.equal(supportsTopLayerExit(), true);
  assert.equal(doc.inserts, 2);
}
const docs = Array.from({ length: 128 }, (_, i) => mount(i % 2 === 0));
for (let i = 0; i < 10000; i++) {
  const doc = docs[i % docs.length];
  doc.activate();
  assert.equal(canTransitionDisplay(), i % 2 === 0);
  assert.equal(doc.inserts, 1);
  assert.equal(doc.reads, 2);
  assert.equal(attached.size, 0);
}
console.log("[PASS] display transition cache isolation, recovery and cleanup");
