// Shared pure-JS text and UTF-16 surrogate boundary helpers (used by Worker and Node client).

export function isHighSurrogate(code) {
  return code >= 0xd800 && code <= 0xdbff;
}

export function isLowSurrogate(code) {
  return code >= 0xdc00 && code <= 0xdfff;
}

export function clampSurrogateBoundary(str, idx, preferForward = false) {
  if (idx <= 0) return 0;
  if (idx >= str.length) return str.length;
  if (isLowSurrogate(str.charCodeAt(idx)) && isHighSurrogate(str.charCodeAt(idx - 1))) {
    return preferForward ? idx + 1 : idx - 1;
  }
  return idx;
}
