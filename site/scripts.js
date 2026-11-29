'use strict';

// The HTML is complete without JavaScript. Reveal controls after wiring them up.
const root = document.documentElement;
const hero = document.querySelector('.hero');
const cityImage = document.querySelector('#city-image');
const motionToggle = document.querySelector('.motion-toggle');
const reducedMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
const finePointer = window.matchMedia('(hover: hover) and (pointer: fine)');
const sceneButtons = [...document.querySelectorAll('[data-scene]')];
const sceneStatus = document.querySelector('#scene-status');
const sceneOriginal = document.querySelector('#scene-original');
const scenes = {
  miami: { src: 'img/miami-ocean-drive.webp', original: 'img/originals/miami-ocean-drive.png', label: 'Ocean Drive' },
  everglades: { src: 'img/everglades-ai-alligator.webp', original: 'img/originals/everglades-ai-alligator.png', label: 'Everglades' },
};

// Storage can be blocked in privacy modes. Preferences are optional.
function readPreference(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}
function savePreference(key, value) {
  try { localStorage.setItem(key, value); } catch { /* Session-only preference. */ }
}

let motionPreference = readPreference('em-motion');
let motionEnabled = false;
let frame = 0;
let pointerX = 0;
let pointerY = 0;

function resetPosition() {
  cancelAnimationFrame(frame);
  frame = 0;
  root.style.removeProperty('--city-x');
  root.style.removeProperty('--city-y');
}

function updateMotion() {
  motionEnabled = !reducedMotion.matches && motionPreference !== 'off';
  root.dataset.motion = motionEnabled ? 'on' : 'off';
  motionToggle.setAttribute('aria-pressed', String(motionEnabled));
  motionToggle.textContent = reducedMotion.matches ? 'Motion: off (system)' : `Motion: ${motionEnabled ? 'on' : 'off'}`;
  motionToggle.disabled = reducedMotion.matches;
  if (!motionEnabled) resetPosition();
}

motionToggle.addEventListener('click', () => {
  motionPreference = motionEnabled ? 'off' : 'on';
  savePreference('em-motion', motionPreference);
  updateMotion();
});
reducedMotion.addEventListener('change', updateMotion);
finePointer.addEventListener('change', resetPosition);
updateMotion();
motionToggle.hidden = false;

// Coalesce mouse movement into one paint. There is no idle animation loop.
hero.addEventListener('pointermove', (event) => {
  if (!motionEnabled || !finePointer.matches || event.pointerType !== 'mouse') return;
  const bounds = hero.getBoundingClientRect();
  pointerX = (event.clientX - bounds.left) / bounds.width - 0.5;
  pointerY = (event.clientY - bounds.top) / bounds.height - 0.5;
  if (frame) return;
  frame = requestAnimationFrame(() => {
    root.style.setProperty('--city-x', `${pointerX * 14}px`);
    root.style.setProperty('--city-y', `${pointerY * 10}px`);
    frame = 0;
  });
});
hero.addEventListener('pointerleave', resetPosition);
window.addEventListener('blur', resetPosition);
document.addEventListener('visibilitychange', () => { if (document.hidden) resetPosition(); });

let sceneRequest = 0;
async function selectScene(key, announce = true) {
  if (!Object.hasOwn(scenes, key)) return;
  const request = ++sceneRequest;
  const scene = scenes[key];
  const candidate = new Image();
  candidate.src = scene.src;
  try {
    // Keep the current scene visible until the selected image is ready.
    await candidate.decode();
    if (request !== sceneRequest) return;
    cityImage.src = scene.src;
    sceneOriginal.href = scene.original;
    root.dataset.scene = key;
    sceneButtons.forEach((button) => button.setAttribute('aria-pressed', String(button.dataset.scene === key)));
    savePreference('em-scene', key);
    if (announce) sceneStatus.textContent = `${scene.label} scene selected.`;
  } catch {
    if (request === sceneRequest) sceneStatus.textContent = 'That scene could not load. Your previous view is still here.';
  }
}

sceneButtons.forEach((button) => button.addEventListener('click', () => selectScene(button.dataset.scene)));
document.querySelector('.scene-console').hidden = false;
const savedScene = readPreference('em-scene');
if (savedScene && Object.hasOwn(scenes, savedScene)) selectScene(savedScene, false);
