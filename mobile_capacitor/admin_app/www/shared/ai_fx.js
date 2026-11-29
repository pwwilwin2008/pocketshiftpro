(function () {
  const canvas = document.getElementById("aiNeuralCanvas");
  if (!canvas || !canvas.getContext) return;

  const prefersReduced =
    window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  let width = 0;
  let height = 0;
  let nodes = [];
  let mouse = { x: -9999, y: -9999 };
  let tick = 0;

  function resize() {
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    width = window.innerWidth;
    height = window.innerHeight;
    canvas.width = Math.floor(width * dpr);
    canvas.height = Math.floor(height * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const targetCount = Math.max(24, Math.min(50, Math.floor((width * height) / 30000)));
    nodes = [];
    for (let i = 0; i < targetCount; i++) {
      nodes.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.32,
        vy: (Math.random() - 0.5) * 0.32,
        r: 1.8 + Math.random() * 2.0,
        tone: i % 3 === 0 ? "#10B981" : i % 2 === 0 ? "#6366F1" : "#F59E0B",
      });
    }
  }

  let lastFrame = 0;

  function drawFrame(now) {
    if (!prefersReduced && now && now - lastFrame < 48) {
      requestAnimationFrame(drawFrame);
      return;
    }
    lastFrame = now || 0;
    ctx.clearRect(0, 0, width, height);
    tick += 0.014;

    // Subtle geometric signal waves on dark dual-colour canvas
    ctx.save();
    for (let w = 0; w < 2; w++) {
      ctx.beginPath();
      const baseY = height * (0.2 + w * 0.1);
      for (let x = 0; x <= width; x += 28) {
        const y =
          baseY +
          Math.sin(x * 0.0045 + tick * (1.2 + w * 0.5)) * 18 +
          Math.cos(x * 0.002 - tick) * 10;
        if (x === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.strokeStyle = w === 0 ? "rgba(16, 185, 129, 0.1)" : "rgba(99, 102, 241, 0.09)";
      ctx.lineWidth = 1.3;
      ctx.stroke();
    }
    ctx.restore();

    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i];
      if (!prefersReduced) {
        a.x += a.vx;
        a.y += a.vy;
        if (a.x < 0 || a.x > width) a.vx *= -1;
        if (a.y < 0 || a.y > height) a.vy *= -1;
      }

      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j];
        const dx = a.x - b.x;
        const dy = a.y - b.y;
        const dist = Math.hypot(dx, dy);
        if (dist < 165) {
          const alpha = (1 - dist / 165) * 0.14;
          ctx.beginPath();
          ctx.moveTo(a.x, a.y);
          ctx.lineTo(b.x, b.y);
          ctx.strokeStyle = `rgba(52, 211, 153, ${alpha.toFixed(3)})`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      }

      const mdx = a.x - mouse.x;
      const mdy = a.y - mouse.y;
      const mdist = Math.hypot(mdx, mdy);
      if (mdist < 190) {
        const alpha = (1 - mdist / 190) * 0.25;
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(mouse.x, mouse.y);
        ctx.strokeStyle = `rgba(129, 140, 248, ${alpha.toFixed(3)})`;
        ctx.lineWidth = 1.1;
        ctx.stroke();
      }

      ctx.beginPath();
      ctx.arc(a.x, a.y, a.r, 0, Math.PI * 2);
      ctx.fillStyle = a.tone;
      ctx.globalAlpha = 0.26;
      ctx.fill();
      ctx.globalAlpha = 1;
    }

    if (!prefersReduced) {
      requestAnimationFrame(drawFrame);
    }
  }

  window.addEventListener("resize", resize);
  window.addEventListener("mousemove", (e) => {
    mouse.x = e.clientX;
    mouse.y = e.clientY;
  });

  resize();
  drawFrame(0);
})();
