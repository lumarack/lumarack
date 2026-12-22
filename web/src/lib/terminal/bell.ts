// The terminal bell's sound (R0.10), from WebAudio: no file, and at most one
// a second however often a host rings.
let last = -Infinity;
let audio: AudioContext | null = null;

export function beep(now = Date.now()) {
  if (now - last < 1000 || typeof AudioContext === 'undefined') return;
  last = now;
  try {
    audio ??= new AudioContext();
    const tone = audio.createOscillator();
    const volume = audio.createGain();
    volume.gain.value = 0.05;
    tone.frequency.value = 880;
    tone.connect(volume).connect(audio.destination);
    tone.start();
    tone.stop(audio.currentTime + 0.12);
  } catch {
    // No sound here; the terminal works without it.
  }
}
