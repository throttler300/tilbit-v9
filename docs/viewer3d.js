// Pure HTML5 Canvas rotatable 3D perspective & elevation viewer (zero WebGL dependency)
// Works cleanly on desktop and mobile touchscreens; supports 1-click PNG snapshot export.

export class SpatialViewer3D {
  constructor(canvas) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.features = [];
    this.azimuth = -0.65;
    this.pitch = 0.52;
    this.zoom = 1.0;
    this.zExaggeration = 1.5;
    this.dragging = false;
    this.lastX = 0;
    this.lastY = 0;
    this._bindEvents();
    this.render();
  }

  _bindEvents() {
    const start = (x, y) => { this.dragging = true; this.lastX = x; this.lastY = y; };
    const move = (x, y) => {
      if (!this.dragging) return;
      const dx = x - this.lastX;
      const dy = y - this.lastY;
      this.lastX = x;
      this.lastY = y;
      this.azimuth += dx * 0.01;
      this.pitch = Math.max(0.15, Math.min(1.35, this.pitch + dy * 0.008));
      this.render();
    };
    const end = () => { this.dragging = false; };

    this.canvas.addEventListener("mousedown", (e) => start(e.clientX, e.clientY));
    window.addEventListener("mousemove", (e) => move(e.clientX, e.clientY));
    window.addEventListener("mouseup", end);
    this.canvas.addEventListener("touchstart", (e) => {
      if (e.touches.length === 1) start(e.touches[0].clientX, e.touches[0].clientY);
    }, { passive: true });
    this.canvas.addEventListener("touchmove", (e) => {
      if (this.dragging && e.touches.length === 1) move(e.touches[0].clientX, e.touches[0].clientY);
    }, { passive: true });
    this.canvas.addEventListener("touchend", end);
    this.canvas.addEventListener("wheel", (e) => {
      e.preventDefault();
      this.zoom = Math.max(0.5, Math.min(2.4, this.zoom - Math.sign(e.deltaY) * 0.1));
      this.render();
    }, { passive: false });
  }

  setFeatures(features) { this.features = Array.isArray(features) ? features : []; this.render(); }
  setExaggeration(val) { this.zExaggeration = Number(val) || 1.5; this.render(); }
  resetView() { this.azimuth = -0.65; this.pitch = 0.52; this.zoom = 1.0; this.render(); }

  exportPngDataUrl() {
    this.render(800, 480);
    return this.canvas.toDataURL("image/png");
  }

  _project(nx, ny, nz, w, h) {
    const ca = Math.cos(this.azimuth), sa = Math.sin(this.azimuth);
    const cp = Math.cos(this.pitch), sp = Math.sin(this.pitch);
    const rx = nx * ca - ny * sa;
    const ry = nx * sa + ny * ca;
    const py = ry * cp - nz * sp;
    const pz = ry * sp + nz * cp;
    const scale = Math.min(w, h) * 0.34 * this.zoom;
    const persp = 3.2 / (3.2 + py * 0.55);
    return { x: w * 0.5 + rx * scale * persp, y: h * 0.60 - pz * scale * persp, depth: py };
  }

  render(forceW = null, forceH = null) {
    const ctx = this.ctx;
    const dpr = window.devicePixelRatio || 1;
    const rect = this.canvas.getBoundingClientRect();
    const w = forceW || (rect.width > 10 ? Math.round(rect.width) : 640);
    const h = forceH || (rect.height > 10 ? Math.round(rect.height) : 360);
    if (this.canvas.width !== w * dpr || this.canvas.height !== h * dpr) {
      this.canvas.width = w * dpr;
      this.canvas.height = h * dpr;
    }
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.fillStyle = "#f8fafc";
    ctx.fillRect(0, 0, w, h);

    ctx.strokeStyle = "#e2e8f0";
    ctx.lineWidth = 1;
    for (let g = -1; g <= 1.001; g += 0.25) {
      const a1 = this._project(g, -1, 0, w, h), a2 = this._project(g, 1, 0, w, h);
      ctx.beginPath(); ctx.moveTo(a1.x, a1.y); ctx.lineTo(a2.x, a2.y); ctx.stroke();
      const b1 = this._project(-1, g, 0, w, h), b2 = this._project(1, g, 0, w, h);
      ctx.beginPath(); ctx.moveTo(b1.x, b1.y); ctx.lineTo(b2.x, b2.y); ctx.stroke();
    }

    const nPt = this._project(0, -1.12, 0, w, h);
    ctx.fillStyle = "#64748b";
    ctx.font = "600 11px system-ui, -apple-system, sans-serif";
    ctx.fillText("N", nPt.x - 4, nPt.y + 4);

    if (!this.features.length) {
      ctx.fillStyle = "#475569";
      ctx.font = "500 14px system-ui, -apple-system, sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Drop a pin or upload a file to inspect in 3D", w / 2, h / 2);
      ctx.textAlign = "left";
      return;
    }

    const lons = this.features.map((f) => f.lon);
    const lats = this.features.map((f) => f.lat);
    const minLon = Math.min(...lons), maxLon = Math.max(...lons);
    const minLat = Math.min(...lats), maxLat = Math.max(...lats);
    const span = Math.max(maxLon - minLon, maxLat - minLat, 0.002);
    const midLon = (minLon + maxLon) / 2, midLat = (minLat + maxLat) / 2;

    const validZ = this.features.map((f) => f.z).filter((z) => z !== null && Number.isFinite(z));
    const minZ = validZ.length ? Math.min(0, ...validZ) : 0;
    const maxZ = validZ.length ? Math.max(10, ...validZ) : 10;
    const zSpan = Math.max(maxZ - minZ, 1);

    const projected = this.features.map((f) => {
      const nx = ((f.lon - midLon) / span) * 1.45;
      const ny = -((f.lat - midLat) / span) * 1.45;
      const hasZ = f.z !== null && Number.isFinite(f.z);
      const nz = hasZ ? (((f.z - minZ) / zSpan) * 0.65 + 0.08) * this.zExaggeration : 0;
      return { f, hasZ, base: this._project(nx, ny, 0, w, h), top: this._project(nx, ny, nz, w, h) };
    });

    if (projected.length > 1) {
      ctx.strokeStyle = "#0ea5e9";
      ctx.lineWidth = 2;
      ctx.beginPath();
      projected.forEach((p, idx) => {
        if (idx === 0) ctx.moveTo(p.top.x, p.top.y);
        else ctx.lineTo(p.top.x, p.top.y);
      });
      ctx.stroke();
    }

    const sorted = [...projected].sort((a, b) => b.base.depth - a.base.depth);
    for (const p of sorted) {
      if (p.hasZ) {
        ctx.strokeStyle = "#0284c7";
        ctx.lineWidth = 2.5;
        ctx.beginPath(); ctx.moveTo(p.base.x, p.base.y); ctx.lineTo(p.top.x, p.top.y); ctx.stroke();
        ctx.fillStyle = "#94a3b8";
        ctx.beginPath(); ctx.arc(p.base.x, p.base.y, 3, 0, Math.PI * 2); ctx.fill();
        ctx.fillStyle = "#0369a1";
        ctx.beginPath(); ctx.arc(p.top.x, p.top.y, 5.5, 0, Math.PI * 2); ctx.fill();
        ctx.strokeStyle = "#ffffff";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      } else {
        ctx.strokeStyle = "#d97706";
        ctx.lineWidth = 2;
        ctx.setLineDash([3, 3]);
        ctx.beginPath(); ctx.arc(p.base.x, p.base.y, 6, 0, Math.PI * 2); ctx.stroke();
        ctx.setLineDash([]);
      }
      if (sorted.length <= 12) {
        ctx.fillStyle = "#0f172a";
        ctx.font = "600 11px system-ui, -apple-system, sans-serif";
        const zLabel = p.hasZ
          ? " (" + Math.round(p.f.z * 3.28084) + " ft / " + p.f.z.toFixed(1) + " m)"
          : " (no Z data)";
        ctx.fillText(String(p.f.name).slice(0, 22) + zLabel, p.top.x + 8, p.top.y - 4);
      }
    }

    ctx.fillStyle = "#475569";
    ctx.font = "500 11px system-ui, -apple-system, sans-serif";
    const summaryText = validZ.length
      ? "Drag to orbit · Scroll to zoom · Elevation range: " + Math.min(...validZ).toFixed(1) + " m – " + Math.max(...validZ).toFixed(1) + " m"
      : "Drag to orbit · Dashed amber markers indicate no elevation data outside US 3DEP coverage";
    ctx.fillText(summaryText, 12, h - 12);
  }
}
