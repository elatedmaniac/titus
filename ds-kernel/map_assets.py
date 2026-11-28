"""Receipt-checked adapter for Discord /map create; rendering lives in session_maps."""

from pathlib import Path

import session_maps
from session_maps import geography as geography


def local_file(name):
    if not Path(name).name.startswith("asset-"):
        raise ValueError("Select a staged asset filename from this session.")
    return session_maps.local_file(name)


def create(
    filename,
    basemap,
    latitude="latitude",
    longitude="longitude",
    label="",
    expected_sha="",
    basemap_sha="",
    category="",
    approximate="",
):
    frame = session_maps.load(
        local_file(filename),
        expected_sha=expected_sha,
        latitude=latitude,
        longitude=longitude,
        label=label,
        category=category,
        approximate=approximate,
    )
    return session_maps.render(
        frame,
        basemap=local_file(basemap),
        basemap_sha=basemap_sha,
        attribution="Natural Earth · Regional overview · Boundaries are not current conflict control",
    )
