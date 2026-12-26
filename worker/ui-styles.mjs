// Shared SVG brand assets and HTML escaping for Worker-rendered OAuth pages.
// OAuth stylesheets are served statically from public/oauth.css to keep Worker JS lean and CSP strict.

export function escHtml(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export const FAVICON_SVG =
  '<svg width="64" height="64" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg">' +
  '<defs><linearGradient id="g" x1="8" y1="8" x2="56" y2="56" gradientUnits="userSpaceOnUse"><stop stop-color="#D9FBFF"/><stop offset="0.52" stop-color="#47C6FF"/><stop offset="1" stop-color="#1F3FFF"/></linearGradient></defs>' +
  '<rect width="64" height="64" rx="16" fill="#0F1E34"/>' +
  '<path d="M32 6L55 19V45L32 58L9 45V19Z" stroke="url(#g)" stroke-width="5" stroke-linejoin="round"/>' +
  '<path d="M32 20L43 26V38L32 44L21 38V26Z" fill="#164E82" stroke="#47C6FF" stroke-width="3.5" stroke-linejoin="round"/>' +
  '<circle cx="32" cy="32" r="4.5" fill="#D9FBFF"/></svg>';

export function renderApertureEmblem(size = 44) {
  const ticks = Array.from({ length: 48 }, (_, i) => {
    const rad = (i * Math.PI * 2) / 48;
    const major = i % 4 === 0;
    const cardinal = i % 12 === 0;
    const r1 = major ? 21 : 22.5;
    const x1 = (28 + Math.cos(rad) * r1).toFixed(2);
    const y1 = (28 + Math.sin(rad) * r1).toFixed(2);
    const x2 = (28 + Math.cos(rad) * 25).toFixed(2);
    const y2 = (28 + Math.sin(rad) * 25).toFixed(2);
    const stroke = cardinal ? "#47C6FF" : "currentColor";
    const op = cardinal ? "0.95" : major ? "0.34" : "0.14";
    return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke="${stroke}" stroke-opacity="${op}" stroke-width="${major ? "1.3" : "0.9"}" stroke-linecap="round"/>`;
  }).join("");

  return (
    `<svg width="${size}" height="${size}" viewBox="0 0 56 56" fill="none" aria-hidden="true" xmlns="http://www.w3.org/2000/svg">` +
    '<defs><linearGradient id="gmhOauthG" x1="14" y1="14" x2="42" y2="42" gradientUnits="userSpaceOnUse"><stop stop-color="#D9FBFF"/><stop offset="0.52" stop-color="#47C6FF"/><stop offset="1" stop-color="#1F3FFF"/></linearGradient></defs>' +
    `${ticks}` +
    '<circle cx="28" cy="28" r="16.5" stroke="currentColor" stroke-opacity="0.18" stroke-width="1"/>' +
    '<path d="M28 15.5L39 21.8V34.2L28 40.5L17 34.2V21.8L28 15.5Z" stroke="url(#gmhOauthG)" stroke-width="2.2" stroke-linejoin="round"/>' +
    '<path d="M28 21.5L34 25V31L28 34.5L22 31V25L28 21.5Z" fill="#47C6FF" fill-opacity="0.24" stroke="#47C6FF" stroke-width="1.4" stroke-linejoin="round"/>' +
    '<circle cx="28" cy="28" r="2.6" fill="#D9FBFF"/></svg>'
  );
}
