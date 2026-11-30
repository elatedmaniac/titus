"""Offline, session-local geographic rendering for run_python and /map create."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import tempfile
import zipfile

import geopandas as gpd
import numpy as np
import pandas as pd
from shapely import get_coordinates
from shapely.geometry import LineString, box

MAX_BYTES = 128 * 1024**2
MAX_ROWS = 100_000
MAX_FEATURES = 5_000


def local_file(name: str | Path) -> Path:
    path = Path(name)
    if path.name != str(name) or path.is_symlink() or not path.is_file():
        raise ValueError("Use a regular file in this session, without directories or URLs.")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("Map input exceeds the 128 MiB processing limit.")
    return path


def _sha(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def geography(archive: str | Path, *, layer: str = "") -> gpd.GeoDataFrame:
    """Read one local, bounded shapefile ZIP. Multiple layers require a selection."""
    with zipfile.ZipFile(local_file(archive)) as source, tempfile.TemporaryDirectory() as directory:
        members = source.infolist()
        if len(members) > 100 or sum(m.file_size for m in members) > MAX_BYTES:
            raise ValueError("Geography archive exceeds processing limits.")
        names = set()
        for item in members:
            name = Path(item.filename)
            kind = (item.external_attr >> 16) & 0o170000
            if (
                name.name != item.filename
                or "\\" in item.filename
                or kind not in (0, 0o100000)
                or item.filename.casefold() in names
            ):
                raise ValueError("Unsafe archive entry.")
            names.add(item.filename.casefold())
        shapes = [
            m
            for m in members
            if Path(m.filename).suffix.lower() == ".shp"
            and (not layer or Path(m.filename).stem == layer)
        ]
        if len(shapes) != 1:
            raise ValueError("Basemap needs one shapefile; select a layer by its filename stem.")
        shape = Path(shapes[0].filename)
        for item in members:
            name = Path(item.filename)
            if name.stem == shape.stem and name.suffix.lower() in {
                ".shp",
                ".shx",
                ".dbf",
                ".prj",
                ".cpg",
            }:
                (Path(directory) / name.name).write_bytes(source.read(item))
        frame = gpd.read_file(Path(directory) / shape.name, engine="pyogrio")
        if frame.crs is None or not 0 < len(frame) <= MAX_FEATURES:
            raise ValueError("Invalid basemap CRS or feature count.")
        return frame.to_crs(4326)


def points(
    data: pd.DataFrame,
    *,
    latitude="latitude",
    longitude="longitude",
    label="",
    category="",
    approximate="",
) -> gpd.GeoDataFrame:
    """WGS84 observations; invalid coordinates are excluded and counted."""
    columns = [latitude, longitude] + [v for v in (label, category, approximate) if v]
    if len(data) > MAX_ROWS or any(c not in data for c in columns):
        raise ValueError("Check input columns and the 100,000-row limit.")
    lat = pd.to_numeric(data[latitude], errors="coerce")
    lon = pd.to_numeric(data[longitude], errors="coerce")
    valid = lat.between(-85, 85) & lon.between(-180, 180)
    if not 0 < int(valid.sum()) <= MAX_FEATURES:
        raise ValueError("Need 1–5,000 valid points; latitudes must be within ±85 degrees.")
    selected = data.loc[valid].copy()
    result = gpd.GeoDataFrame(
        selected, geometry=gpd.points_from_xy(lon[valid], lat[valid]), crs=4326
    )
    for source, target in ((label, "label"), (category, "category"), (approximate, "approximate")):
        if source:
            result[target] = selected[source]
    result.attrs.update(input_rows=len(data), excluded=int((~valid).sum()))
    return result


def load(filename: str | Path, *, expected_sha="", **point_columns) -> gpd.GeoDataFrame:
    """Load local CSV/TSV/Parquet coordinates, GeoParquet, or RFC7946 GeoJSON."""
    path = local_file(filename)
    digest = _sha(path)
    if expected_sha and digest != expected_sha:
        raise ValueError("Input changed since admission; add the revision as a new asset.")
    if path.suffix.lower() in {".geojson", ".json"}:
        payload = json.loads(path.read_text())
        if (
            not isinstance(payload, dict)
            or payload.get("type") != "FeatureCollection"
            or not isinstance(payload.get("features"), list)
        ):
            raise ValueError("GeoJSON must be a FeatureCollection.")
        if "crs" in payload:
            raise ValueError("GeoJSON must use RFC7946 WGS84 coordinates without a crs override.")
        if not 0 < len(payload["features"]) <= MAX_FEATURES:
            raise ValueError("Need 1–5,000 GeoJSON features.")
        frame = gpd.GeoDataFrame.from_features(payload["features"], crs=4326)
    elif path.suffix.lower() == ".parquet":
        from session_parquet import facts

        # pandas and geopandas read the file in this process, so a child reads it first: a
        # file that would end the reader ends the child (session_parquet).
        described = facts(path, max_rows=MAX_ROWS)
        if described["rows"] > MAX_ROWS:
            raise ValueError("Map input exceeds 100,000 rows.")
        if described["geo"]:
            frame = gpd.read_parquet(path)
        else:
            frame = points(pd.read_parquet(path), **point_columns)
    elif path.suffix.lower() in {".csv", ".tsv"}:
        frame = points(
            pd.read_csv(
                path, sep="\t" if path.suffix.lower() == ".tsv" else ",", nrows=MAX_ROWS + 1
            ),
            **point_columns,
        )
    else:
        raise ValueError("Use CSV, TSV, Parquet, GeoParquet or GeoJSON session data.")
    for target in ("label", "category", "approximate"):
        source = point_columns.get(target)
        if source:
            if source not in frame:
                raise ValueError(f"Missing {target} column: {source}")
            frame[target] = frame[source]
    frame.attrs["input_sha256"] = digest
    return frame


def tracks(
    observations: gpd.GeoDataFrame, *, entity: str, timestamp: str, max_gap_minutes: float = 30
) -> gpd.GeoDataFrame:
    """Connect ordered samples of the same entity; never imply an observed route."""
    if not np.isfinite(max_gap_minutes) or max_gap_minutes <= 0:
        raise ValueError("Track gap must be a positive finite number of minutes.")
    frame = _features(observations)
    if entity not in observations or timestamp not in observations:
        raise ValueError("Specify entity and timestamp columns.")
    if not (frame.geometry.geom_type == "Point").all():
        raise ValueError("Tracks require point observations.")
    times = [pd.Timestamp(t) for t in observations[timestamp]]
    if any(pd.isna(t) or t.tzinfo is None for t in times) or observations[entity].isna().any():
        raise ValueError("Tracks require entity IDs and timezone-aware timestamps.")
    frame["entity"] = observations[entity].astype(str).to_numpy()
    frame["time"] = pd.to_datetime(times, utc=True)
    rows, omitted = [], 0
    for name, group in frame.groupby("entity", sort=False):
        ordered = group.sort_values("time")
        for i in range(1, len(ordered)):
            first, last = ordered.iloc[i - 1], ordered.iloc[i]
            gap = (last["time"] - first["time"]).total_seconds()
            if not 0 < gap <= max_gap_minutes * 60 or abs(last.geometry.x - first.geometry.x) > 180:
                omitted += 1
                continue
            rows.append(
                {
                    "geometry": LineString([first.geometry, last.geometry]),
                    "label": name[:80],
                    "category": last.category,
                    "approximate": bool(first.approximate or last.approximate),
                }
            )
    result = gpd.GeoDataFrame(
        rows, columns=["geometry", "label", "category", "approximate"], crs=4326
    )
    result.attrs.update(
        omitted_connections=omitted,
        precision="Connections between samples, not observed travel routes",
    )
    return result


def _features(frame: gpd.GeoDataFrame) -> gpd.GeoDataFrame:
    if not isinstance(frame, gpd.GeoDataFrame) or frame.crs is None:
        raise ValueError("Supply a GeoDataFrame with an explicit CRS.")
    if not 0 < len(frame) <= MAX_FEATURES:
        raise ValueError("Need 1–5,000 geographic features.")
    result = frame.to_crs(4326).copy().reset_index(drop=True)
    supported = {"Point", "MultiPoint", "LineString", "MultiLineString", "Polygon", "MultiPolygon"}
    if (
        result.geometry.isna().any()
        or result.geometry.is_empty.any()
        or not result.geometry.is_valid.all()
        or not result.geometry.geom_type.isin(supported).all()
    ):
        raise ValueError("Unsupported, empty or invalid geometry; repair inputs explicitly.")
    coordinates = get_coordinates(result.geometry.values)
    if (
        len(coordinates) > 1_000_000
        or not np.isfinite(coordinates).all()
        or (np.abs(coordinates[:, 0]) > 180).any()
        or (np.abs(coordinates[:, 1]) > 85).any()
    ):
        raise ValueError("Geometry exceeds coordinate/vertex limits for a regional map.")
    for column in ("label", "category"):
        result[column] = (
            result[column].fillna("").astype(str).str.slice(0, 80) if column in result else ""
        )
    if "approximate" not in result:
        result["approximate"] = False
    elif not result["approximate"].dropna().map(lambda v: isinstance(v, (bool, np.bool_))).all():
        raise ValueError("approximate must contain booleans, not inferred precision.")
    result["approximate"] = result["approximate"].fillna(False).astype(bool)
    if result["category"].nunique() > 12:
        raise ValueError("Use at most 12 categories per map.")
    return result[["geometry", "label", "category", "approximate"]]


def render(
    features: gpd.GeoDataFrame,
    *,
    basemap,
    output="map",
    title="Mapped observations",
    attribution="User-supplied geography",
    basemap_sha="",
    bounds=None,
    show=True,
) -> dict:
    """Render points/lines/polygons against actual local geography; no fallback scatter plot."""
    import matplotlib.pyplot as plt
    from matplotlib.lines import Line2D
    from PIL import Image as PillowImage

    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", output):
        raise ValueError("Output must be a simple session filename prefix.")
    paths = {suffix: Path(output + suffix) for suffix in (".png", ".geojson", "-manifest.json")}
    if any(p.is_symlink() for p in paths.values()):
        raise ValueError("Refusing symlink output.")
    frame = _features(features)
    if isinstance(basemap, (str, Path)):
        base_path = local_file(basemap)
        base_digest = _sha(base_path)
        if basemap_sha and base_digest != basemap_sha:
            raise ValueError("Basemap changed since admission; acquire a fresh copy.")
        background = geography(base_path) if base_path.suffix.lower() == ".zip" else load(base_path)
    elif isinstance(basemap, gpd.GeoDataFrame):
        if basemap.crs is None or not 0 < len(basemap) <= MAX_FEATURES:
            raise ValueError("Basemap requires an explicit CRS and bounded feature count.")
        background, base_digest = basemap.to_crs(4326), None
        if basemap_sha:
            raise ValueError("A receipt hash requires the original basemap file.")
    else:
        raise ValueError("Supply a local basemap file or GeoDataFrame.")
    if background.geometry.isna().any() or not background.geometry.is_valid.all():
        raise ValueError("Invalid basemap geometry.")
    west, south, east, north = frame.total_bounds
    if east - west > 180:
        raise ValueError("Antimeridian-spanning data must be split into regional maps.")
    dx, dy = max((east - west) * 0.15, 0.1), max((north - south) * 0.15, 0.1)
    if bounds is None:
        bounds = [
            max(-180, west - dx),
            max(-85, south - dy),
            min(180, east + dx),
            min(85, north + dy),
        ]
        # Expand in display coordinates to fit the map panel without stretching it.
        left, bottom, right, top = gpd.GeoSeries([box(*bounds)], crs=4326).to_crs(3857).total_bounds
        cx, cy = (left + right) / 2, (bottom + top) / 2
        half_width = max((right - left) / 2, (top - bottom) * 1.5 / 2)
        half_height = max((top - bottom) / 2, (right - left) / 1.5 / 2)
        expanded = (
            gpd.GeoSeries(
                [box(cx - half_width, cy - half_height, cx + half_width, cy + half_height)],
                crs=3857,
            )
            .to_crs(4326)
            .total_bounds
        )
        # Do not wrap an expanded view across the dateline.
        if expanded[0] <= west and expanded[2] >= east and expanded[2] - expanded[0] <= 180:
            bounds = [
                max(-180, expanded[0]),
                max(-85, expanded[1]),
                min(180, expanded[2]),
                min(85, expanded[3]),
            ]
    else:
        bounds = np.asarray(bounds, dtype=float)
        if (
            bounds.shape != (4,)
            or not np.isfinite(bounds).all()
            or not -180 <= bounds[0] < bounds[2] <= 180
            or not -85 <= bounds[1] < bounds[3] <= 85
            or bounds[2] - bounds[0] > 180
            or bounds[0] > west
            or bounds[1] > south
            or bounds[2] < east
            or bounds[3] < north
        ):
            raise ValueError(
                "Bounds must be a regional WGS84 [west, south, east, north] extent containing all features."
            )
    region = box(*bounds)
    background = background.loc[background.intersects(region), ["geometry"]].copy()
    if background.empty:
        raise ValueError(
            "Basemap has no geography in this extent; acquire a covering basemap or widen the region."
        )
    background.geometry = background.geometry.intersection(region)
    projected = frame.to_crs(3857)
    categories = list(frame["category"].unique())
    colors = {name: plt.get_cmap("tab20")(i) for i, name in enumerate(categories)}
    with plt.rc_context({"text.usetex": False}):
        fig, ax = plt.subplots(figsize=(11, 8), dpi=130)
        try:
            ax.set_facecolor("#cce6f4")
            background.to_crs(3857).plot(ax=ax, color="#ede9db", edgecolor="#7b858d", linewidth=0.6)
            for category, color in colors.items():
                for approximate in (False, True):
                    subset = projected[
                        (projected.category == category) & (projected.approximate == approximate)
                    ]
                    for kind, options in (
                        ("Point", {"markersize": 42, "marker": "x" if approximate else "o"}),
                        ("LineString", {"linewidth": 2, "linestyle": "--" if approximate else "-"}),
                        (
                            "Polygon",
                            {
                                "alpha": 0.4,
                                "linewidth": 1.5,
                                "linestyle": "--" if approximate else "-",
                            },
                        ),
                    ):
                        part = subset[subset.geometry.geom_type.isin([kind, "Multi" + kind])]
                        if not part.empty:
                            part.plot(ax=ax, color=color, zorder=3, **options)
            if len(frame) <= 40:
                for row in projected.itertuples():
                    if row.label:
                        anchor = row.geometry.representative_point()
                        ax.annotate(
                            row.label + (" [approx.]" if row.approximate else ""),
                            (anchor.x, anchor.y),
                            xytext=(5, 5),
                            textcoords="offset points",
                            fontsize=8,
                            parse_math=False,
                        )
            if any(categories):
                ax.legend(
                    handles=[
                        Line2D([], [], color=c, label=n or "Uncategorized")
                        for n, c in colors.items()
                    ],
                    loc="best",
                )
            extent = gpd.GeoSeries([region], crs=4326).to_crs(3857).total_bounds
            ax.set(xlim=(extent[0], extent[2]), ylim=(extent[1], extent[3]), aspect="equal")
            ax.set_title(str(title)[:140], parse_math=False)
            ax.set_xticks([])
            ax.set_yticks([])
            caption = (
                str(attribution)[:160]
                + "\nCoordinates as supplied; x/dashes mark approximate features. Lines do not establish observed travel routes."
            )
            fig.text(0.04, 0.015, caption, fontsize=8, parse_math=False)
            fig.tight_layout(rect=(0, 0.07, 1, 1))
            fig.savefig(paths[".png"], bbox_inches="tight", pad_inches=0.15)
        finally:
            plt.close(fig)
    with PillowImage.open(paths[".png"]) as picture:
        picture.convert("RGB").quantize(colors=256).save(paths[".png"], optimize=True)
    if paths[".png"].stat().st_size > 1_500_000:
        raise ValueError("Map exceeds the image-delivery budget.")
    paths[".geojson"].write_text(frame.to_json(drop_id=True, na="null"))
    manifest = {
        "renderer": "session_maps",
        "plotted": len(frame),
        "rows": features.attrs.get("input_rows", len(frame)),
        "excluded": features.attrs.get("excluded", 0),
        "input_sha256": features.attrs.get("input_sha256"),
        "basemap_sha256": base_digest,
        "basemap_features": len(background),
        "source": str(attribution)[:160],
        "approximate": int(frame.approximate.sum()),
        "bounds": [float(v) for v in bounds],
        "crs": "EPSG:3857",
        "geojson_crs": "EPSG:4326",
        "geometry_types": frame.geom_type.value_counts().to_dict(),
        "precision": features.attrs.get(
            "precision", "Coordinates supplied by caller; no geocoding or inferred precision"
        ),
        "omitted_connections": features.attrs.get("omitted_connections", 0),
        "png_sha256": _sha(paths[".png"]),
        "geojson_sha256": _sha(paths[".geojson"]),
        "artifacts": [str(p) for p in paths.values()],
    }
    paths["-manifest.json"].write_text(json.dumps(manifest, indent=2))
    if show:
        from IPython.display import Image, display

        display(Image(filename=str(paths[".png"])))
    return manifest
