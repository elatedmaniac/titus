"""Reusable geographic rendering, precision and session-file boundaries."""

import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import geopandas as gpd
import pandas as pd
from shapely.geometry import LineString, Point, box
import session_maps as maps
import session_parquet as parquet


class SessionMapsTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        self.base = gpd.GeoDataFrame(geometry=[box(30, 25, 60, 40)], crs=4326)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_mixed_geometry_projection_precision_and_receipts(self):
        frame = gpd.GeoDataFrame(
            {
                "label": ["City centroid", "Reported connection", "Area"],
                "category": ["Location", "Connection", "Area"],
                "approximate": [True, True, False],
                "private_column": ["never exported"] * 3,
            },
            geometry=[
                Point(51.4, 35.7),
                LineString([(51.4, 35.7), (35, 32.8)]),
                box(34, 31, 36, 33),
            ],
            crs=4326,
        ).to_crs(3857)
        report = maps.render(frame, basemap=self.base, show=False)
        self.assertEqual(report["geometry_types"], {"Point": 1, "LineString": 1, "Polygon": 1})
        self.assertEqual(report["approximate"], 2)
        extent = gpd.GeoSeries([box(*report["bounds"])], crs=4326).to_crs(3857).total_bounds
        self.assertAlmostEqual((extent[2] - extent[0]) / (extent[3] - extent[1]), 1.5)
        self.assertEqual(
            report["png_sha256"], hashlib.sha256(Path("map.png").read_bytes()).hexdigest()
        )
        exported = json.loads(Path("map.geojson").read_text())
        self.assertAlmostEqual(exported["features"][0]["geometry"]["coordinates"][0], 51.4)
        self.assertEqual(
            set(exported["features"][0]["properties"]), {"label", "category", "approximate"}
        )

    def test_tracks_sort_group_and_omit_gaps(self):
        frame = maps.points(
            pd.DataFrame(
                {
                    "latitude": [35, 35.1, 35.2, 35.3, 36],
                    "longitude": [50, 50.1, 50.2, 50.3, 51],
                    "ship": ["a", "a", "a", "a", "b"],
                    "time": [
                        "2026-09-13T12:10Z",
                        "2026-09-13T12:00Z",
                        "2026-09-13T15:00Z",
                        "2026-09-13T15:00Z",
                        "2026-09-13T12:10Z",
                    ],
                    "approximate": [True, False, False, False, False],
                }
            )
        )
        track = maps.tracks(frame, entity="ship", timestamp="time")
        self.assertEqual(len(track), 1)
        self.assertEqual(track.attrs["omitted_connections"], 2)
        self.assertEqual(list(track.geometry.iloc[0].coords)[0], (50.1, 35.1))
        self.assertTrue(track.approximate.iloc[0])
        report = maps.render(track, basemap=self.base, show=False)
        self.assertEqual(report["omitted_connections"], 2)
        self.assertIn("not observed", report["precision"])
        frame["time"] = "2026-09-13T12:00"
        with self.assertRaisesRegex(ValueError, "timezone"):
            maps.tracks(frame, entity="ship", timestamp="time")

    def test_geojson_and_geoparquet_custom_columns(self):
        frame = gpd.GeoDataFrame(
            {"name": ["Approximate area"], "uncertain": [True]},
            geometry=[box(34, 31, 36, 33)],
            crs=4326,
        )
        Path("areas.geojson").write_text(frame.to_json())
        frame.to_parquet("areas.parquet")
        for name in ("areas.geojson", "areas.parquet"):
            loaded = maps.load(name, label="name", approximate="uncertain")
            self.assertEqual(loaded.label.iloc[0], "Approximate area")
            self.assertTrue(loaded.approximate.iloc[0])
            self.assertEqual(maps.render(loaded, basemap=self.base, show=False)["approximate"], 1)
        aborts = [sys.executable, "-c", "import os, signal; os.kill(os.getpid(), signal.SIGABRT)"]
        with patch.object(parquet, "CHILD", aborts), self.assertRaisesRegex(ValueError, "SIGABRT"):
            maps.load("areas.parquet", label="name", approximate="uncertain")
        Path("bad.json").write_text("[]")
        with self.assertRaises(ValueError):
            maps.load("bad.json")

    def test_no_scatter_fallback_and_explicit_bounds(self):
        frame = gpd.GeoDataFrame(geometry=[Point(61, 35)], crs=4326)
        with self.assertRaisesRegex(ValueError, "no geography"):
            maps.render(frame, basemap=self.base, show=False)
        report = maps.render(frame, basemap=self.base, bounds=[55, 30, 65, 40], show=False)
        self.assertEqual(report["bounds"], [55, 30, 65, 40])
        for bounds in ([55, 30, 59, 40], [0, 0, 360, 90], [1, 2], [float("nan"), 30, 65, 40]):
            with self.assertRaises(ValueError):
                maps.render(frame, basemap=self.base, bounds=bounds, show=False)

    def test_paths_symlinks_precision_and_crs(self):
        frame = gpd.GeoDataFrame(geometry=[Point(51, 35)], crs=4326)
        with self.assertRaises(ValueError):
            maps.render(frame, basemap=self.base, output="../escaped", show=False)
        Path("target").write_text("untouched")
        Path("map.png").symlink_to("target")
        with self.assertRaisesRegex(ValueError, "symlink"):
            maps.render(frame, basemap=self.base, show=False)
        self.assertEqual(Path("target").read_text(), "untouched")
        Path("map.png").unlink()
        frame["approximate"] = "False"
        with self.assertRaisesRegex(ValueError, "booleans"):
            maps.render(frame, basemap=self.base, show=False)
        with self.assertRaisesRegex(ValueError, "explicit CRS"):
            maps.render(gpd.GeoDataFrame(geometry=[Point(51, 35)]), basemap=self.base, show=False)


result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(SessionMapsTests)
)
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
