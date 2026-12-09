// Animated wallpaper: falling 0/1 + ASCII rain over a slow-zooming spider backdrop.
(() => {
  const c = document.getElementById("rain"), x = c.getContext("2d");
  const still = matchMedia("(prefers-reduced-motion: reduce)").matches;
  let cols, drops, size = 16;
  const resize = () => { c.width = innerWidth; c.height = innerHeight;
    cols = Math.ceil(c.width / size); drops = Array.from({ length: cols }, () => Math.random() * -50); };
  addEventListener("resize", resize); resize();
  window.RED = false; // set true on the enter-code page: red TERMINATE + ASCII key columns
  const WORD = "TERMINATE ", KEY = "116 101 114 109 105 110 97 116 101 ";
  const chars = "01010101ASCII{}<>/\\", W = "TERMINATE", K = "116101114109105110097116101";
  (function draw() {
    x.globalCompositeOperation = "destination-out"; x.fillStyle = "rgba(0,0,0,.14)"; x.fillRect(0, 0, c.width, c.height); x.globalCompositeOperation = "source-over"; // fade trails to transparent so the spider shows through
    x.font = size + "px monospace";
    drops.forEach((y, i) => {
      const m = i % 6;  // every 6th column: red TERMINATE letters; offset column: red ASCII key codes
      const ch = m === 0 ? W[(y | 0) % 9] : m === 3 ? K[(y | 0) % K.length] : chars[Math.random() * chars.length | 0];
      x.shadowBlur = m === 0 || m === 3 ? 10 : 0; x.shadowColor = "#ff2a2a";
      x.fillStyle = m === 0 ? "#ff2a2a" : m === 3 ? "rgba(255,60,60,.8)" : Math.random() > .97 ? "#fff" : "rgba(32,221,245,.75)";
      x.fillText(ch, i * size, y * size); x.shadowBlur = 0;
      drops[i] = y * size > c.height && Math.random() > .975 ? 0 : y + 1;
    });
    if (!still) setTimeout(() => requestAnimationFrame(draw), 45);
  })();
})();
