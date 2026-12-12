"use strict";
// Applied before first paint (loaded in <head>) so a saved light/dark choice never flashes the other theme.
try { const t = localStorage.getItem("pqc-theme"); if (t === "light" || t === "dark") document.documentElement.setAttribute("data-theme", t); } catch (e) { /* storage blocked: follow the OS */ }
