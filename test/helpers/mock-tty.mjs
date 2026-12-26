// Mock TTY input/output streams for testing zero-echo secret prompts without a real console.

import assert from "node:assert/strict";
import { PassThrough, Writable } from "node:stream";

export function createMockTtyInput({
  isTTY = true,
  isRaw = false,
  hasSetRawMode = true,
  paused = true,
  setRawModeImpl = null,
  resumeImpl = null,
  pauseImpl = null,
} = {}) {
  const input = new PassThrough();
  const rawModeCalls = [];
  let pauseCalls = 0;
  let resumeCalls = 0;

  input.isTTY = isTTY;
  input.isRaw = isRaw;
  if (paused) {
    input.pause();
  }

  if (hasSetRawMode) {
    input.setRawMode = (mode) => {
      const next = Boolean(mode);
      rawModeCalls.push(next);
      if (setRawModeImpl) {
        setRawModeImpl(next, input);
      }
      input.isRaw = next;
      return input;
    };
  }

  const origPause = input.pause.bind(input);
  const origResume = input.resume.bind(input);

  input.pause = () => {
    pauseCalls++;
    if (pauseImpl) {
      pauseImpl(input);
    }
    return origPause();
  };

  input.resume = () => {
    resumeCalls++;
    if (resumeImpl) {
      resumeImpl(input);
    }
    return origResume();
  };

  return {
    input,
    rawModeCalls,
    getPauseCalls: () => pauseCalls,
    getResumeCalls: () => resumeCalls,
    listenerCounts: () => ({
      data: input.listenerCount("data"),
      end: input.listenerCount("end"),
      close: input.listenerCount("close"),
      error: input.listenerCount("error"),
      keypress: input.listenerCount("keypress"),
    }),
  };
}

export function createMockOutput({ isTTY = true, onWrite = null } = {}) {
  const chunks = [];
  const output = new Writable({
    write(chunk, _enc, cb) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      if (onWrite) {
        try {
          onWrite(buf.toString("utf8"), output);
        } catch (err) {
          cb(err);
          return;
        }
      }
      chunks.push(buf);
      cb();
    },
  });
  output.isTTY = isTTY;
  output.columns = 80;
  output.rows = 24;
  return {
    output,
    getText: () => Buffer.concat(chunks).toString("utf8"),
    clear: () => {
      chunks.length = 0;
    },
  };
}

export function assertNoSecretLeak(text, secret, label) {
  const hay = String(text || "");
  const sec = String(secret || "");
  assert.ok(sec.length > 0, `Test setup error: empty secret for ${label}`);
  assert.ok(!hay.includes(sec), `${label} leaked full secret`);
  if (sec.length >= 6) {
    assert.ok(!hay.includes(sec.slice(0, 6)), `${label} leaked secret prefix (6 chars)`);
    assert.ok(!hay.includes(sec.slice(0, 4)), `${label} leaked secret prefix (4 chars)`);
    assert.ok(!hay.includes(sec.slice(-4)), `${label} leaked secret suffix (4 chars)`);
    const mid = Math.floor(sec.length / 2);
    assert.ok(!hay.includes(sec.slice(mid - 2, mid + 2)), `${label} leaked secret middle fragment`);
  }
}
