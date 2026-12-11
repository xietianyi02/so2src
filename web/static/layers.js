export function drawLayers(canvas) {
  if (!canvas) return;
  const ctx = canvas.getContext("2d");
  const paint = () => {
    const w = canvas.clientWidth,
      h = canvas.clientHeight;
    if (!w || !h) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = w * dpr;
    canvas.height = h * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const scale = Math.min(w / 460, h / 220);
    ctx.translate((w - 460 * scale) * 0.52, (h - 220 * scale) / 2);
    ctx.scale(scale, scale);
    const project = (u, v, z) => [
      223 + u * 1.08 - v * 0.91,
      166 + u * 0.32 + v * 0.43 - z,
    ];
    function path(points, fill, stroke, width = 1) {
      ctx.beginPath();
      points.forEach(([x, y], i) => (i ? ctx.lineTo(x, y) : ctx.moveTo(x, y)));
      if (fill) {
        ctx.closePath();
        ctx.fillStyle = fill;
        ctx.fill();
      }
      if (stroke) {
        ctx.lineWidth = width;
        ctx.strokeStyle = stroke;
        ctx.stroke();
      }
    }
    function quad(u0, v0, u1, v1, z) {
      return [
        [u0, v0],
        [u1, v0],
        [u1, v1],
        [u0, v1],
      ].map(([u, v]) => project(u, v, z));
    }
    function track(coords, z, color, width) {
      path(
        coords.map(([u, v]) => project(u, v, z)),
        null,
        color,
        width,
      );
    }
    function pin(x, y, r, color) {
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(x, y, r, 0, Math.PI * 2);
      ctx.fill();
    }
    for (let n = -130; n <= 150; n += 10)
      for (let m = -105; m <= 95; m += 10) {
        const [x, y] = project(n, m, -6);
        pin(x, y, 0.65, "rgba(118,206,163,.28)");
      }
    const glow = ctx.createRadialGradient(222, 120, 3, 222, 120, 125);
    glow.addColorStop(0, "rgba(70,219,144,.25)");
    glow.addColorStop(1, "rgba(28,97,72,0)");
    ctx.fillStyle = glow;
    ctx.fillRect(65, 6, 295, 212);
    const layers = [
      { z: 13, r: 65, fill: "#193d33", side: "#102f26", edge: "#4c846b" },
      { z: 45, r: 65, fill: "#225943", side: "#173d30", edge: "#79b28a" },
      { z: 81, r: 65, fill: "#286949", side: "#184832", edge: "#a4dfa1" },
      { z: 116, r: 65, fill: "#367e52", side: "#225b3d", edge: "#c5eeb1" },
    ];
    ctx.setLineDash([2, 4]);
    for (const [u, v] of [
      [-63, -63],
      [63, -63],
      [-63, 63],
      [63, 63],
    ]) {
      path(
        [project(u, v, 9), project(u, v, 116)],
        null,
        "rgba(166,229,175,.42)",
      );
    }
    ctx.setLineDash([]);
    for (const [index, l] of layers.entries()) {
      const { r, z } = l;
      const top = quad(-r, -r, r, r, z),
        bot = quad(-r, -r, r, r, z - 7);
      path([top[1], bot[1], bot[2], top[2]], l.side, l.edge, 0.8);
      path([top[2], bot[2], bot[3], top[3]], l.side, l.edge, 0.8);
      path(top, l.fill, l.edge, 1.3);
      path(
        quad(-r + 4, -r + 4, r - 4, r - 4, z),
        null,
        "rgba(173,232,174,.62)",
        0.65,
      );
      const color = index === 3 ? "#a2d5a1" : "#73b28b";
      for (let k = 0; k < 10; k++) {
        const s = -52 + k * 11;
        track(
          [
            [-57, s],
            [-41, s],
            [-35, s - 5],
            [-24, s - 5],
          ],
          z + 0.2,
          color,
          0.82,
        );
        track(
          [
            [55, s],
            [46, s],
            [40, s + 5],
            [28, s + 5],
          ],
          z + 0.2,
          color,
          0.82,
        );
        if (k % 2 === 0)
          track(
            [
              [s, -55],
              [s, -37],
              [s + 6, -31],
              [s + 6, -24],
            ],
            z + 0.2,
            color,
            0.8,
          );
      }
      for (const [u, v] of [
        [-54, -54],
        [54, -54],
        [54, 54],
        [-54, 54],
      ]) {
        const [x, y] = project(u, v, z);
        pin(x, y, 2.1, "#b9dcae");
        pin(x, y, 1, l.side);
      }
      if (index === 3) {
        path(quad(-25, -24, 27, 26, z + 0.3), "#254e35", "#b3dfaa");
        path(quad(-21, -21, 24, 22, z + 1), "#467c4d", "#8dbb87", 0.75);
        for (let a = -17; a < 21; a += 7)
          for (let d = -16; d < 20; d += 7) {
            path(
              quad(a, d, a + 3.5, d + 3.5, z + 1.4),
              (a + d) % 3 === 0 ? "#d4eeb0" : "#779e6c",
              null,
            );
          }
        for (let j = 0; j < 8; j++)
          track(
            [
              [-12 + j * 7, 57],
              [-12 + j * 7, 43],
              [-16 + j * 7, 38],
              [-16 + j * 7, 31],
            ],
            z,
            color,
            0.8,
          );
      }
    }
    ctx.font = '9px "IBM Plex Mono",monospace';
    for (const [z, label, bump] of [
      [116, ".text", -14],
      [73, ".rodata", 2],
      [33, ".data", 10],
    ]) {
      const [x, y] = project(64, -27, z);
      path(
        [
          [x, y],
          [x + 17, y],
          [x + 28, y + bump],
          [375, y + bump],
        ],
        null,
        "rgba(174,222,183,.6)",
        0.8,
      );
      pin(x, y, 1.6, "#b1dfab");
      ctx.fillStyle = "#b3cbb9";
      ctx.fillText(label, 380, y + bump + 3);
    }
  };
  const observer = new ResizeObserver(paint);
  observer.observe(canvas);
  paint();
  return () => observer.disconnect();
}
