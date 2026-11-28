"""General map renderer: real projected polygon background, hashes and archive bounds."""

import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
import zipfile

import geopandas as gpd
from shapely.geometry import box
import map_assets


class MapAssetsTests(unittest.TestCase):
    def setUp(self):
        self.old = Path.cwd()
        self.tmp = tempfile.TemporaryDirectory()
        os.chdir(self.tmp.name)
        self.csv = Path("asset-1234567890abcdef.csv")
        self.csv.write_text(
            "name,latitude,longitude\nSynthetic Tehran,35.7,51.4\nSynthetic Haifa,32.8,35.0\nInvalid,99,50\n"
        )
        frame = gpd.GeoDataFrame(
            {"name": ["Synthetic test geography"]}, geometry=[box(30, 25, 60, 40)], crs=4326
        )
        frame.to_file("country.shp", driver="ESRI Shapefile", engine="pyogrio")
        self.base = Path("asset-abcdef1234567890.zip")
        with zipfile.ZipFile(self.base, "w") as archive:
            for item in Path.cwd().glob("country.*"):
                archive.write(item, item.name)

    def tearDown(self):
        os.chdir(self.old)
        self.tmp.cleanup()

    def test_geography_and_output(self):
        result = map_assets.create(
            self.csv.name,
            self.base.name,
            label="name",
            expected_sha=hashlib.sha256(self.csv.read_bytes()).hexdigest(),
        )
        self.assertEqual((result["rows"], result["plotted"], result["excluded"]), (3, 2, 1))
        self.assertEqual(result["basemap_features"], 1)
        self.assertTrue(Path("map.png").read_bytes().startswith(b"\x89PNG"))
        self.assertEqual(len(json.loads(Path("map.geojson").read_text())["features"]), 2)
        self.assertLess(result["bounds"][0], 35)
        self.assertGreater(result["bounds"][2], 51.4)

    def test_changed_assets(self):
        with self.assertRaisesRegex(ValueError, "Input changed"):
            map_assets.create(self.csv.name, self.base.name, expected_sha="wrong")
        with self.assertRaisesRegex(ValueError, "Basemap changed"):
            map_assets.create(self.csv.name, self.base.name, basemap_sha="wrong")

    def test_unsafe_archive(self):
        with zipfile.ZipFile(self.base, "w") as archive:
            archive.writestr("../outside.shp", b"data")
        with self.assertRaisesRegex(ValueError, "Unsafe archive"):
            map_assets.geography(self.base.name)
        self.assertFalse((Path.cwd().parent / "outside.shp").exists())

    def test_wrong_extent_and_paths(self):
        self.csv.write_text("latitude,longitude\n0,-179\n0,179\n")
        with self.assertRaisesRegex(ValueError, "Antimeridian"):
            map_assets.create(self.csv.name, self.base.name)
        with self.assertRaises(ValueError):
            map_assets.local_file("../" + self.csv.name)
        Path("asset-link.csv").symlink_to(self.csv)
        with self.assertRaises(ValueError):
            map_assets.local_file("asset-link.csv")


result = unittest.TextTestRunner().run(
    unittest.defaultTestLoader.loadTestsFromTestCase(MapAssetsTests)
)
failed = len(result.errors) + len(result.failures)
print(f"{result.testsRun - failed} passed, {failed} failed")
raise SystemExit(bool(failed))
