"use strict";

function formatSlug(text) {
  return String(text || "demo")
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-");
}

function run() {
  const slug = formatSlug("LureBox Clean Fixture");
  console.log(JSON.stringify({ ok: true, slug }));
  return { ok: true, slug };
}

module.exports = { formatSlug, run };
