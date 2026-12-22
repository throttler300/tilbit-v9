// Global Zero-Cap Client-Side Elevation Tile Decoder (AWS Open Data Terrarium RGB PNGs)
// Formula: elevation_m = (R * 256 + G + B / 256) - 32768
// Covers 1,000+ points in 1-4 tile HTTP requests globally at $0 server cost and 0 rate limits.

export const TERRARIUM_TILE_URL = "https://s3.amazonaws.com/elevation-tiles-prod/terrarium/{z}/{x}/{y}.png";
export const DEFAULT_TILE_ZOOM = 12; // ~38m ground sample at equator, 1 tile = ~9.7 km across

/**
 * Decode a single AWS Terrarium RGB pixel into elevation in meters.
 */
export function decodeTerrariumRgb(r, g, b) {
  return r * 256 + g + b / 256 - 32768;
}

/**
 * Convert lon/lat (WGS84) at slippy-map zoom z to tile coordinates and 256x256 pixel index.
 */
export function lonLatToTilePixel(lon, lat, zoom = DEFAULT_TILE_ZOOM) {
  const clampedLat = Math.max(-85.05112878, Math.min(85.05112878, lat));
  const n = Math.pow(2, zoom);
  const xFloat = ((lon + 180) / 360) * n;
  const latRad = (clampedLat * Math.PI) / 180;
  const yFloat = ((1 - Math.log(Math.tan(latRad) + 1 / Math.cos(latRad)) / Math.PI) / 2) * n;

  const tx = Math.max(0, Math.min(n - 1, Math.floor(xFloat)));
  const ty = Math.max(0, Math.min(n - 1, Math.floor(yFloat)));
  const px = Math.max(0, Math.min(255, Math.floor((xFloat - tx) * 256)));
  const py = Math.max(0, Math.min(255, Math.floor((yFloat - ty) * 256)));

  return { z: zoom, tx, ty, px, py, key: `${zoom}/${tx}/${ty}` };
}

/**
 * Group an array of { lon, lat } features into the minimum set of unique tiles needed.
 */
export function planTilesForFeatures(features, zoom = DEFAULT_TILE_ZOOM) {
  const tileMap = new Map();
  const placements = [];
  for (let i = 0; i < features.length; i++) {
    const f = features[i];
    const loc = lonLatToTilePixel(f.lon, f.lat, zoom);
    placements.push(loc);
    if (!tileMap.has(loc.key)) {
      tileMap.set(loc.key, { z: loc.z, tx: loc.tx, ty: loc.ty, key: loc.key });
    }
  }
  return { tiles: [...tileMap.values()], placements };
}

/**
 * Browser Terrarium tile cache & parallel batch elevation lifter.
 */
export class TerrariumElevationClient {
  constructor({ maxCacheTiles = 128, urlTemplate = TERRARIUM_TILE_URL } = {}) {
    this.maxCacheTiles = maxCacheTiles;
    this.urlTemplate = urlTemplate;
    this.cache = new Map(); // key -> Uint8ClampedArray (256*256*4)
    this.inflight = new Map();
  }

  tileUrl(z, tx, ty) {
    return this.urlTemplate.replace("{z}", String(z)).replace("{x}", String(tx)).replace("{y}", String(ty));
  }

  async _fetchTilePixels(z, tx, ty) {
    const key = `${z}/${tx}/${ty}`;
    if (this.cache.has(key)) {
      const val = this.cache.get(key);
      this.cache.delete(key);
      this.cache.set(key, val);
      return { pixels: val, cached: true };
    }
    if (this.inflight.has(key)) {
      const pixels = await this.inflight.get(key);
      return { pixels, cached: true };
    }

    const promise = (async () => {
      const url = this.tileUrl(z, tx, ty);
      const resp = await fetch(url, { mode: "cors" });
      if (!resp.ok) throw new Error(`Terrarium tile HTTP ${resp.status} for ${key}`);
      const blob = await resp.blob();
      const bitmap = await createImageBitmap(blob);
      const canvas = typeof OffscreenCanvas !== "undefined"
        ? new OffscreenCanvas(256, 256)
        : Object.assign(document.createElement("canvas"), { width: 256, height: 256 });
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(bitmap, 0, 0, 256, 256);
      if (typeof bitmap.close === "function") bitmap.close();
      const imgData = ctx.getImageData(0, 0, 256, 256).data;
      if (this.cache.size >= this.maxCacheTiles) {
        const oldest = this.cache.keys().next().value;
        this.cache.delete(oldest);
      }
      this.cache.set(key, imgData);
      return imgData;
    })();

    this.inflight.set(key, promise);
    try {
      const pixels = await promise;
      return { pixels, cached: false };
    } finally {
      this.inflight.delete(key);
    }
  }

  async getElevation(lon, lat, zoom = DEFAULT_TILE_ZOOM) {
    const t0 = performance.now();
    const loc = lonLatToTilePixel(lon, lat, zoom);
    const { pixels, cached } = await this._fetchTilePixels(loc.z, loc.tx, loc.ty);
    const idx = (loc.py * 256 + loc.px) * 4;
    const elevationM = Math.round(decodeTerrariumRgb(pixels[idx], pixels[idx + 1], pixels[idx + 2]) * 100) / 100;
    return {
      elevationM,
      tileKey: loc.key,
      zoom: loc.z,
      cached,
      elapsedMs: Math.round(performance.now() - t0),
    };
  }

  /**
   * Lift any number of features (100, 1,000, 5,000+) into 3D using minimal Terrarium tile fetches.
   */
  async liftFeatures(features, { zoom = DEFAULT_TILE_ZOOM, overwriteExisting = false, concurrency = 6 } = {}) {
    const t0 = performance.now();
    const targets = [];
    for (let i = 0; i < features.length; i++) {
      if (overwriteExisting || features[i].z === null || features[i].z === undefined) {
        targets.push({ index: i, lon: features[i].lon, lat: features[i].lat });
      }
    }
    if (targets.length === 0) {
      return { liftedCount: 0, tileCount: 0, elapsedMs: 0, zoom };
    }

    const { tiles, placements } = planTilesForFeatures(targets, zoom);
    const tileData = new Map();

    // Bounded-concurrency tile fetch
    let cursor = 0;
    const workers = Array.from({ length: Math.min(concurrency, tiles.length) }, async () => {
      while (cursor < tiles.length) {
        const tile = tiles[cursor++];
        try {
          const { pixels } = await this._fetchTilePixels(tile.z, tile.tx, tile.ty);
          tileData.set(tile.key, pixels);
        } catch (_err) {
          tileData.set(tile.key, null);
        }
      }
    });
    await Promise.all(workers);

    let liftedCount = 0;
    for (let i = 0; i < targets.length; i++) {
      const loc = placements[i];
      const pixels = tileData.get(loc.key);
      if (!pixels) continue;
      const idx = (loc.py * 256 + loc.px) * 4;
      const elevM = Math.round(decodeTerrariumRgb(pixels[idx], pixels[idx + 1], pixels[idx + 2]) * 100) / 100;
      const feat = features[targets[i].index];
      feat.z = elevM;
      feat.z_source = "terrarium_tile";
      liftedCount++;
    }

    return {
      liftedCount,
      tileCount: tiles.length,
      elapsedMs: Math.max(1, Math.round(performance.now() - t0)),
      zoom,
    };
  }
}
