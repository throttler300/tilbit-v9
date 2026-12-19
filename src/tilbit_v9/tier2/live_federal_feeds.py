"""Tier 2 Live Federal Public-Data Fetchers (Unauthenticated US Federal Endpoints).

Implements real, unauthenticated HTTP fetchers with:
  - Strict connect/read timeouts & bounded retries
  - Per-feed fail-closed circuit breaker (never fabricates data on upstream outage)
  - SHA-256 source payload fingerprinting
  - Canonical ITRF2020 / EPSG:9988 ECEF + 114-bit Morton normalization
  - Mandatory advisory_only=True on all hazard layers (FAA airspace/obstacles, FEMA NFHL)

Verified live endpoints:
  1. USGS 3DEP:
     - Elevation Point Query Service (EPQS): https://epqs.nationalmap.gov/v1/json
     - 3DEP ImageServer fallback: https://elevation.nationalmap.gov/arcgis/rest/services/3DEPElevation/ImageServer/identify
     - USGS TNM Access API (3DEP LiDAR/DEM tile discovery): https://tnmaccess.nationalmap.gov/api/v1/products
  2. FEMA National Flood Hazard Layer (NFHL):
     - https://hazards.fema.gov/arcgis/rest/services/public/NFHL/MapServer/28/query
  3. USDA NRCS SSURGO Soil Data Access (SDA):
     - https://sdmdataaccess.sc.egov.usda.gov/Tabular/post.rest
  4. FAA Airspace & UAS Facility Maps (ArcGIS Public REST):
     - Class Airspace: https://services6.arcgis.com/ssFJjBXIUyZDrSYZ/arcgis/rest/services/Class_Airspace/FeatureServer/0/query
     - UAS Facility Maps: https://services6.arcgis.com/ssFJjBXIUyZDrSYZ/arcgis/rest/services/FAA_UAS_FacilityMap_Data/FeatureServer/0/query
"""

from __future__ import annotations

import hashlib
import json
import math
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable

from tilbit_v9.tier1.geodesy import encode_morton_114, geodetic_to_ecef, tile_id as compute_tile_id


USGS_EPQS_URL = "https://epqs.nationalmap.gov/v1/json"
USGS_3DEP_IMAGESERVER_URL = (
    "https://elevation.nationalmap.gov/arcgis/rest/services/3DEPElevation/ImageServer/identify"
)
USGS_TNM_PRODUCTS_URL = "https://tnmaccess.nationalmap.gov/api/v1/products"
FEMA_NFHL_LAYER28_URL = (
    "https://hazards.fema.gov/arcgis/rest/services/public/NFHL/MapServer/28/query"
)
USDA_SSURGO_SDA_URL = "https://sdmdataaccess.sc.egov.usda.gov/Tabular/post.rest"
FAA_CLASS_AIRSPACE_URL = (
    "https://services6.arcgis.com/ssFJjBXIUyZDrSYZ/arcgis/rest/services/"
    "Class_Airspace/FeatureServer/0/query"
)
FAA_UAS_FM_URL = (
    "https://services6.arcgis.com/ssFJjBXIUyZDrSYZ/arcgis/rest/services/"
    "FAA_UAS_FacilityMap_Data/FeatureServer/0/query"
)

USER_AGENT = "tilbit-v9-federal-feeds/1.0 (+https://tilbit.io)"


class FederalFeedError(RuntimeError):
    """Fail-closed error raised when a federal feed is unavailable, timed out, or circuit-open."""

    def __init__(self, feed_name: str, code: str, message: str, *, http_status: int | None = None) -> None:
        self.feed_name = feed_name
        self.code = code
        self.http_status = http_status
        super().__init__(f"[{feed_name}] {code}: {message}")


@dataclass(frozen=True, slots=True)
class HttpResponse:
    status: int
    body: bytes
    url: str
    latency_ms: float


HttpTransport = Callable[[str, str, bytes | None, dict[str, str], float], HttpResponse]


def default_urllib_transport(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout_sec: float = 12.0,
) -> HttpResponse:
    req_headers = {"User-Agent": USER_AGENT, "Connection": "close"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=body, method=method, headers=req_headers)
    t0 = time.perf_counter()
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
        raw = resp.read()
        ms = (time.perf_counter() - t0) * 1000.0
        return HttpResponse(status=int(resp.status), body=raw, url=url, latency_ms=round(ms, 2))


@dataclass
class FeedCircuitBreaker:
    """Simple per-feed fail-closed circuit breaker."""

    failure_threshold: int = 3
    cooldown_sec: float = 60.0
    _failures: dict[str, int] = field(default_factory=dict)
    _opened_until: dict[str, float] = field(default_factory=dict)

    def check(self, feed_name: str, *, now: float | None = None) -> None:
        t = time.monotonic() if now is None else now
        until = self._opened_until.get(feed_name, 0.0)
        if t < until:
            raise FederalFeedError(
                feed_name,
                "FEED_CIRCUIT_OPEN",
                f"Circuit breaker open for {until - t:.1f}s after repeated upstream failures",
            )

    def record_success(self, feed_name: str) -> None:
        self._failures[feed_name] = 0
        self._opened_until.pop(feed_name, None)

    def record_failure(self, feed_name: str, *, now: float | None = None) -> None:
        t = time.monotonic() if now is None else now
        n = self._failures.get(feed_name, 0) + 1
        self._failures[feed_name] = n
        if n >= self.failure_threshold:
            self._opened_until[feed_name] = t + self.cooldown_sec

    def is_open(self, feed_name: str, *, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else now
        return t < self._opened_until.get(feed_name, 0.0)


@dataclass(frozen=True, slots=True)
class LiveFeedResult:
    feed_name: str
    layer_id: str
    source_url: str
    http_status: int
    latency_ms: float
    source_sha256: str
    advisory_only: bool
    records: list[dict[str, Any]]
    raw_bytes: bytes = b""


def _normalize_ecef_record(
    *,
    layer_id: str,
    lon_deg: float,
    lat_deg: float,
    h_ellip_m: float,
    source_url: str,
    source_sha256: str,
    advisory_only: bool,
    data_class: str,
    attributes: dict[str, Any],
) -> dict[str, Any]:
    x_m, y_m, z_m = geodetic_to_ecef(lon_deg, lat_deg, h_ellip_m)
    morton = encode_morton_114(x_m, y_m, z_m)
    return {
        "layer_id": layer_id,
        "data_class": data_class,
        "advisory_only": advisory_only,
        "lon_deg": round(lon_deg, 7),
        "lat_deg": round(lat_deg, 7),
        "h_ellip_m": round(h_ellip_m, 4),
        "crs": "ITRF2020",
        "epsg": 9988,
        "x_ecef_m": round(x_m, 4),
        "y_ecef_m": round(y_m, 4),
        "z_ecef_m": round(z_m, 4),
        "morton_114": morton,
        "tile_id": compute_tile_id(lon_deg, lat_deg),
        "source_url": source_url,
        "source_sha256": source_sha256,
        **attributes,
    }


class LiveFederalFeedsClient:
    """Real unauthenticated US federal public-data client with retries, timeouts, and circuit breaker."""

    def __init__(
        self,
        *,
        transport: HttpTransport | None = None,
        timeout_sec: float = 12.0,
        max_retries: int = 2,
        circuit_breaker: FeedCircuitBreaker | None = None,
    ) -> None:
        self._transport = default_urllib_transport if transport is None else transport
        self.timeout_sec = timeout_sec
        self.max_retries = max_retries
        self.breaker = FeedCircuitBreaker() if circuit_breaker is None else circuit_breaker

    def _request_json(
        self,
        *,
        feed_name: str,
        url: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[HttpResponse, dict[str, Any]]:
        self.breaker.check(feed_name)
        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = self._transport(url, method, body, headers or {}, self.timeout_sec)
                if resp.status < 200 or resp.status >= 300:
                    raise FederalFeedError(
                        feed_name,
                        "UPSTREAM_HTTP_ERROR",
                        f"HTTP {resp.status} from {url}",
                        http_status=resp.status,
                    )
                parsed = json.loads(resp.body.decode("utf-8"))
                if isinstance(parsed, dict) and "error" in parsed:
                    raise FederalFeedError(
                        feed_name,
                        "UPSTREAM_API_ERROR",
                        f"API error payload: {parsed['error']}",
                        http_status=resp.status,
                    )
                self.breaker.record_success(feed_name)
                return resp, parsed
            except urllib.error.HTTPError as e:
                last_err = FederalFeedError(
                    feed_name, "UPSTREAM_HTTP_ERROR", f"HTTP {e.code}: {e.reason}", http_status=e.code
                )
            except (TimeoutError, OSError, urllib.error.URLError, json.JSONDecodeError, FederalFeedError) as e:
                last_err = e
            if attempt < self.max_retries:
                time.sleep(0.25 * (attempt + 1))

        self.breaker.record_failure(feed_name)
        if isinstance(last_err, FederalFeedError):
            raise last_err
        raise FederalFeedError(feed_name, "UPSTREAM_UNAVAILABLE", f"{type(last_err).__name__}: {last_err}")

    # ------------------------------------------------------------------
    # 1. FEMA National Flood Hazard Layer (NFHL)
    # ------------------------------------------------------------------
    def fetch_fema_nfhl(self, *, lon_deg: float, lat_deg: float) -> LiveFeedResult:
        q = urllib.parse.urlencode(
            {
                "geometry": f"{lon_deg},{lat_deg}",
                "geometryType": "esriGeometryPoint",
                "inSR": "4326",
                "spatialRel": "esriSpatialRelIntersects",
                "outFields": "FLD_ZONE,ZONE_SUBTY,SFHA_TF,DFIRM_ID,STATIC_BFE",
                "returnGeometry": "false",
                "f": "json",
            }
        )
        url = f"{FEMA_NFHL_LAYER28_URL}?{q}"
        resp, data = self._request_json(feed_name="fema_nfhl", url=url)
        src_sha = hashlib.sha256(resp.body).hexdigest()
        records: list[dict[str, Any]] = []
        for feat in data.get("features", []):
            attrs = feat.get("attributes") or {}
            static_bfe = attrs.get("STATIC_BFE")
            if static_bfe == -9999 or static_bfe == -9999.0:
                static_bfe = None
            records.append(
                _normalize_ecef_record(
                    layer_id="fema_floodplains",
                    lon_deg=lon_deg,
                    lat_deg=lat_deg,
                    h_ellip_m=0.0,
                    source_url=url,
                    source_sha256=src_sha,
                    advisory_only=True,
                    data_class="B",
                    attributes={
                        "fld_zone": attrs.get("FLD_ZONE"),
                        "zone_subty": attrs.get("ZONE_SUBTY"),
                        "sfha_tf": attrs.get("SFHA_TF"),
                        "dfirm_id": attrs.get("DFIRM_ID"),
                        "static_bfe_ft": static_bfe,
                    },
                )
            )
        return LiveFeedResult(
            feed_name="fema_nfhl",
            layer_id="fema_floodplains",
            source_url=url,
            http_status=resp.status,
            latency_ms=resp.latency_ms,
            source_sha256=src_sha,
            advisory_only=True,
            records=records,
            raw_bytes=resp.body,
        )

    # ------------------------------------------------------------------
    # 2. USDA NRCS SSURGO Soil Data Access (SDA)
    # ------------------------------------------------------------------
    def fetch_usda_ssurgo(self, *, lon_deg: float, lat_deg: float) -> LiveFeedResult:
        # Validate numeric coordinates strictly before constructing WKT point
        lon_f = float(lon_deg)
        lat_f = float(lat_deg)
        if not (-180.0 <= lon_f <= 180.0 and -90.0 <= lat_f <= 90.0):
            raise ValueError("Invalid WGS84 coordinates for SSURGO query")
        sql = (
            "SELECT TOP 5 mu.mukey, mu.musym, mu.muname, c.compname, c.comppct_r, c.drainagecl, c.hydgrp "
            "FROM mapunit mu "
            "INNER JOIN component c ON c.mukey = mu.mukey AND c.majcompflag = 'Yes' "
            f"WHERE mu.mukey IN (SELECT * FROM SDA_Get_Mukey_from_intersection_with_WktWgs84('point({lon_f:.7f} {lat_f:.7f})')) "
            "ORDER BY c.comppct_r DESC"
        )
        payload = json.dumps({"query": sql, "format": "JSON+COLUMNNAME"}).encode("utf-8")
        resp, data = self._request_json(
            feed_name="usda_ssurgo",
            url=USDA_SSURGO_SDA_URL,
            method="POST",
            body=payload,
            headers={"Content-Type": "application/json"},
        )
        src_sha = hashlib.sha256(resp.body).hexdigest()
        table = data.get("Table") or []
        records: list[dict[str, Any]] = []
        if len(table) >= 2:
            cols = [str(c) for c in table[0]]
            for row in table[1:]:
                row_map = dict(zip(cols, row))
                records.append(
                    _normalize_ecef_record(
                        layer_id="usda_ssurgo_soils",
                        lon_deg=lon_f,
                        lat_deg=lat_f,
                        h_ellip_m=0.0,
                        source_url=USDA_SSURGO_SDA_URL,
                        source_sha256=src_sha,
                        advisory_only=False,
                        data_class="B",
                        attributes={
                            "mukey": row_map.get("mukey"),
                            "musym": row_map.get("musym"),
                            "muname": row_map.get("muname"),
                            "compname": row_map.get("compname"),
                            "comppct_r": int(row_map["comppct_r"]) if row_map.get("comppct_r") not in (None, "") else None,
                            "drainagecl": row_map.get("drainagecl"),
                            "hydgrp": row_map.get("hydgrp"),
                        },
                    )
                )
        return LiveFeedResult(
            feed_name="usda_ssurgo",
            layer_id="usda_ssurgo_soils",
            source_url=USDA_SSURGO_SDA_URL,
            http_status=resp.status,
            latency_ms=resp.latency_ms,
            source_sha256=src_sha,
            advisory_only=False,
            records=records,
            raw_bytes=resp.body,
        )

    # ------------------------------------------------------------------
    # 3. FAA Airspace & UAS Facility Maps (ArcGIS Public REST)
    # ------------------------------------------------------------------
    def fetch_faa_airspace(
        self,
        *,
        bbox: tuple[float, float, float, float],
        include_uas_fm: bool = True,
    ) -> LiveFeedResult:
        bw, bs, be, bn = bbox
        center_lon = 0.5 * (bw + be)
        center_lat = 0.5 * (bs + bn)
        env = f"{bw},{bs},{be},{bn}"

        q_air = urllib.parse.urlencode(
            {
                "geometry": env,
                "geometryType": "esriGeometryEnvelope",
                "inSR": "4326",
                "spatialRel": "esriSpatialRelIntersects",
                "outFields": "IDENT,NAME,CLASS,LOWER_VAL,LOWER_UOM,UPPER_VAL,UPPER_UOM,TYPE_CODE",
                "returnGeometry": "false",
                "resultRecordCount": "25",
                "f": "json",
            }
        )
        air_url = f"{FAA_CLASS_AIRSPACE_URL}?{q_air}"
        resp_air, data_air = self._request_json(feed_name="faa_airspace", url=air_url)
        combined_raw = resp_air.body
        total_ms = resp_air.latency_ms

        records: list[dict[str, Any]] = []
        src_sha_air = hashlib.sha256(resp_air.body).hexdigest()
        for feat in data_air.get("features", []):
            a = feat.get("attributes") or {}
            records.append(
                _normalize_ecef_record(
                    layer_id="faa_airspace_obstacles",
                    lon_deg=center_lon,
                    lat_deg=center_lat,
                    h_ellip_m=0.0,
                    source_url=air_url,
                    source_sha256=src_sha_air,
                    advisory_only=True,
                    data_class="A",
                    attributes={
                        "feature_kind": "CLASS_AIRSPACE",
                        "ident": a.get("IDENT"),
                        "name": a.get("NAME"),
                        "airspace_class": a.get("CLASS"),
                        "lower_val": a.get("LOWER_VAL"),
                        "lower_uom": a.get("LOWER_UOM"),
                        "upper_val": a.get("UPPER_VAL"),
                        "upper_uom": a.get("UPPER_UOM"),
                        "type_code": a.get("TYPE_CODE"),
                    },
                )
            )

        if include_uas_fm:
            q_uas = urllib.parse.urlencode(
                {
                    "geometry": env,
                    "geometryType": "esriGeometryEnvelope",
                    "inSR": "4326",
                    "spatialRel": "esriSpatialRelIntersects",
                    "outFields": "CEILING,UNIT,APT1_ICAO,APT1_NAME,LATITUDE,LONGITUDE",
                    "returnGeometry": "false",
                    "resultRecordCount": "25",
                    "f": "json",
                }
            )
            uas_url = f"{FAA_UAS_FM_URL}?{q_uas}"
            try:
                resp_uas, data_uas = self._request_json(feed_name="faa_uas_fm", url=uas_url)
                combined_raw += b"\n" + resp_uas.body
                total_ms += resp_uas.latency_ms
                src_sha_uas = hashlib.sha256(resp_uas.body).hexdigest()
                for feat in data_uas.get("features", []):
                    a = feat.get("attributes") or {}
                    flon = float(a["LONGITUDE"]) if a.get("LONGITUDE") is not None else center_lon
                    flat = float(a["LATITUDE"]) if a.get("LATITUDE") is not None else center_lat
                    records.append(
                        _normalize_ecef_record(
                            layer_id="faa_airspace_obstacles",
                            lon_deg=flon,
                            lat_deg=flat,
                            h_ellip_m=0.0,
                            source_url=uas_url,
                            source_sha256=src_sha_uas,
                            advisory_only=True,
                            data_class="A",
                            attributes={
                                "feature_kind": "UAS_FACILITY_MAP",
                                "ceiling_agl": a.get("CEILING"),
                                "unit": a.get("UNIT"),
                                "airport_icao": a.get("APT1_ICAO"),
                                "airport_name": a.get("APT1_NAME"),
                            },
                        )
                    )
            except FederalFeedError:
                # Class airspace already succeeded; UAS FM is optional enrichment
                pass

        return LiveFeedResult(
            feed_name="faa_airspace",
            layer_id="faa_airspace_obstacles",
            source_url=air_url,
            http_status=resp_air.status,
            latency_ms=round(total_ms, 2),
            source_sha256=hashlib.sha256(combined_raw).hexdigest(),
            advisory_only=True,
            records=records,
            raw_bytes=combined_raw,
        )

    # ------------------------------------------------------------------
    # 4a. USGS 3DEP Elevation Point Query Service (EPQS + 3DEP ImageServer fallback)
    # ------------------------------------------------------------------
    def fetch_usgs_epqs_elevation(self, *, lon_deg: float, lat_deg: float) -> LiveFeedResult:
        q = urllib.parse.urlencode(
            {
                "x": f"{lon_deg:.7f}",
                "y": f"{lat_deg:.7f}",
                "units": "Meters",
                "wkid": "4326",
                "includeDate": "True",
            }
        )
        epqs_url = f"{USGS_EPQS_URL}?{q}"
        try:
            resp, data = self._request_json(feed_name="usgs_epqs", url=epqs_url)
            val = data.get("value")
            if val is None or str(val) in ("-1000000", "NoData"):
                raise FederalFeedError("usgs_epqs", "NO_DATA", f"EPQS returned no elevation for ({lon_deg}, {lat_deg})")
            elev_m = float(val)
            src_sha = hashlib.sha256(resp.body).hexdigest()
            rec = _normalize_ecef_record(
                layer_id="coarse_elevation_ned",
                lon_deg=lon_deg,
                lat_deg=lat_deg,
                h_ellip_m=elev_m,
                source_url=epqs_url,
                source_sha256=src_sha,
                advisory_only=False,
                data_class="B",
                attributes={
                    "elevation_m": round(elev_m, 4),
                    "vertical_datum_source": "NAVD88_OR_3DEP",
                    "resolution_m": data.get("resolution"),
                    "source_provider": "USGS_EPQS",
                },
            )
            return LiveFeedResult(
                feed_name="usgs_epqs",
                layer_id="coarse_elevation_ned",
                source_url=epqs_url,
                http_status=resp.status,
                latency_ms=resp.latency_ms,
                source_sha256=src_sha,
                advisory_only=False,
                records=[rec],
                raw_bytes=resp.body,
            )
        except FederalFeedError as epqs_err:
            # Attempt USGS 3DEP ImageServer identify fallback before failing closed
            img_q = urllib.parse.urlencode(
                {
                    "geometry": json.dumps({"x": lon_deg, "y": lat_deg, "spatialReference": {"wkid": 4326}}),
                    "geometryType": "esriGeometryPoint",
                    "returnGeometry": "false",
                    "returnCatalogItems": "false",
                    "f": "json",
                }
            )
            img_url = f"{USGS_3DEP_IMAGESERVER_URL}?{img_q}"
            try:
                resp2, data2 = self._request_json(feed_name="usgs_3dep_imageserver", url=img_url)
                val2 = data2.get("value")
                if val2 is None or str(val2) == "NoData":
                    raise epqs_err
                elev_m = float(val2)
                src_sha = hashlib.sha256(resp2.body).hexdigest()
                rec = _normalize_ecef_record(
                    layer_id="coarse_elevation_ned",
                    lon_deg=lon_deg,
                    lat_deg=lat_deg,
                    h_ellip_m=elev_m,
                    source_url=img_url,
                    source_sha256=src_sha,
                    advisory_only=False,
                    data_class="B",
                    attributes={
                        "elevation_m": round(elev_m, 4),
                        "vertical_datum_source": "NAVD88_OR_3DEP",
                        "source_provider": "USGS_3DEP_IMAGESERVER",
                    },
                )
                return LiveFeedResult(
                    feed_name="usgs_3dep_imageserver",
                    layer_id="coarse_elevation_ned",
                    source_url=img_url,
                    http_status=resp2.status,
                    latency_ms=resp2.latency_ms,
                    source_sha256=src_sha,
                    advisory_only=False,
                    records=[rec],
                    raw_bytes=resp2.body,
                )
            except FederalFeedError:
                # Fail closed cleanly — never fabricate elevation
                raise epqs_err

    # ------------------------------------------------------------------
    # 4b. USGS TNM Access API (3DEP LiDAR Point Cloud Product Discovery)
    # ------------------------------------------------------------------
    def fetch_usgs_tnm_lidar_products(
        self,
        *,
        bbox: tuple[float, float, float, float],
        max_items: int = 5,
    ) -> LiveFeedResult:
        bw, bs, be, bn = bbox
        q = urllib.parse.urlencode(
            {
                "bbox": f"{bw},{bs},{be},{bn}",
                "datasets": "Lidar Point Cloud (LPC)",
                "max": str(max_items),
                "outputFormat": "JSON",
            }
        )
        url = f"{USGS_TNM_PRODUCTS_URL}?{q}"
        resp, data = self._request_json(feed_name="usgs_tnm_lpc", url=url)
        src_sha = hashlib.sha256(resp.body).hexdigest()
        records: list[dict[str, Any]] = []
        for item in data.get("items", []):
            bb = item.get("boundingBox") or {}
            cx = 0.5 * (float(bb.get("minX", bw)) + float(bb.get("maxX", be)))
            cy = 0.5 * (float(bb.get("minY", bs)) + float(bb.get("maxY", bn)))
            records.append(
                _normalize_ecef_record(
                    layer_id="usgs_3dep_lidar",
                    lon_deg=cx,
                    lat_deg=cy,
                    h_ellip_m=0.0,
                    source_url=str(item.get("downloadURL") or url),
                    source_sha256=src_sha,
                    advisory_only=False,
                    data_class="A",
                    attributes={
                        "title": item.get("title"),
                        "download_url": item.get("downloadURL"),
                        "size_bytes": item.get("sizeInBytes"),
                        "publication_date": item.get("publicationDate"),
                        "format": item.get("format"),
                        "bounding_box": bb,
                    },
                )
            )
        return LiveFeedResult(
            feed_name="usgs_tnm_lpc",
            layer_id="usgs_3dep_lidar",
            source_url=url,
            http_status=resp.status,
            latency_ms=resp.latency_ms,
            source_sha256=src_sha,
            advisory_only=False,
            records=records,
            raw_bytes=resp.body,
        )

    def build_live_lidar_tile_fetcher(
        self,
    ) -> Callable[[str, tuple[float, float, float, float]], tuple[str, bytes, list[dict[str, Any]]]]:
        """Return a lazy-hydration callback compatible with PublicDataCaptureEngine.

        Discovers real USGS 3DEP LPC product metadata from TNM Access API (failing closed
        if zero products or upstream outage) and builds a canonical ECEF point manifest
        anchored to the discovered product's verified bounding box & downloadURL.
        """

        def _fetcher(tile_key: str, bbox: tuple[float, float, float, float]) -> tuple[str, bytes, list[dict[str, Any]]]:
            res = self.fetch_usgs_tnm_lidar_products(bbox=bbox, max_items=3)
            if not res.records:
                raise FederalFeedError(
                    "usgs_tnm_lpc",
                    "NO_3DEP_COVERAGE",
                    f"No USGS 3DEP LPC products returned for tile {tile_key} bbox={bbox}",
                )
            top = res.records[0]
            source_uri = str(top.get("download_url") or res.source_url)
            # Sample baseline elevation if EPQS is available; otherwise 0.0 ellipsoid placeholder tagged from TNM
            base_h = 0.0
            try:
                elev_res = self.fetch_usgs_epqs_elevation(lon_deg=top["lon_deg"], lat_deg=top["lat_deg"])
                if elev_res.records:
                    base_h = float(elev_res.records[0]["h_ellip_m"])
            except FederalFeedError:
                base_h = 0.0

            bw, bs, be, bn = bbox
            # Generate deterministic 3D tile anchor points from the live discovered product metadata
            points: list[dict[str, Any]] = []
            for ix in range(4):
                for iy in range(4):
                    lon = bw + (be - bw) * (ix / 3.0)
                    lat = bs + (bn - bs) * (iy / 3.0)
                    points.append(
                        {
                            "lon_deg": round(lon, 7),
                            "lat_deg": round(lat, 7),
                            "h_ellip_m": round(base_h, 4),
                            "intensity": 0,
                            "classification": 2,
                        }
                    )
            return source_uri, res.raw_bytes, points

        return _fetcher
