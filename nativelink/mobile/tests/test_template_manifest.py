"""Synthetic archive contract checks; these fixtures are not APK/IPA builds."""
import json
from pathlib import Path
import plistlib
import tempfile
import unittest
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import zipfile

from template_manifest import inspect_archive, marker


class TemplateArchiveContract(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.bundle = "com.nativerouting.nativelink"

    def tearDown(self):
        self.temp.cleanup()

    def make(self, kind, extra=None):
        path = self.root / ("synthetic-fixture." + ("apk" if kind == "android" else "ipa"))
        if kind == "android":
            entries = {"AndroidManifest.xml": b"synthetic", "classes.dex": b"synthetic",
                       "assets/nativelink-template.json": json.dumps(marker(kind)).encode()}
        else:
            app = "Payload/NativeLink.app"
            common = {"AppGroupIdentifier": "group." + self.bundle, "BasePackageIdentifier": self.bundle,
                      "NativeLinkKeychainAccessGroup": "NATIVELINKPREFIX." + self.bundle + ".nativelink"}
            entries = {app + "/Info.plist": plistlib.dumps({**common, "CFBundleIdentifier": self.bundle, "CFBundleExecutable": "SFI"}),
                       app + "/SFI": b"synthetic", app + "/nativelink-template.json": json.dumps(marker(kind)).encode(),
                       app + "/PlugIns/Extension.appex/Info.plist": plistlib.dumps({**common,
                           "CFBundleIdentifier": self.bundle + ".extension", "CFBundleExecutable": "Extension",
                           "NSExtension": {"NSExtensionPointIdentifier": "com.apple.networkextension.packet-tunnel"}}),
                       app + "/PlugIns/Extension.appex/Extension": b"synthetic"}
        entries.update(extra or {})
        with zipfile.ZipFile(path, "w") as archive:
            for name, content in entries.items():
                archive.writestr(name, content)
        return path

    def test_android_resource_contract(self):
        result = inspect_archive(self.make("android"), "android", self.bundle)
        self.assertEqual(result["bootstrap_member"], "assets/router-bootstrap.json")

    def test_ios_requires_matching_extension_and_group(self):
        result = inspect_archive(self.make("ios"), "ios", self.bundle)
        self.assertEqual(result["ios_app_group"], "group." + self.bundle)
        self.assertEqual(result["extensions"][0]["bundle_id"], self.bundle + ".extension")

    def test_template_rejects_private_activation(self):
        for kind, member in (("android", "assets/router-bootstrap.json"), ("ios", "Payload/NativeLink.app/router-bootstrap.json")):
            with self.subTest(kind=kind):
                with self.assertRaisesRegex(ValueError, "activation"):
                    inspect_archive(self.make(kind, {member: b"{}"}), kind, self.bundle)

    def test_rejects_wrong_protocol(self):
        bad = marker("android")
        bad["supports_router_ca"] = False
        with self.assertRaisesRegex(ValueError, "marker"):
            inspect_archive(self.make("android", {"assets/nativelink-template.json": json.dumps(bad).encode()}), "android", self.bundle)

    def test_rejects_unsafe_members(self):
        with self.assertRaisesRegex(ValueError, "Unsafe"):
            inspect_archive(self.make("android", {"../outside": b"x"}), "android", self.bundle)

    def test_rejects_inconsistent_ios_identity(self):
        with self.assertRaisesRegex(ValueError, "bundle ID"):
            inspect_archive(self.make("ios"), "ios", "com.another.nativelink")

    def test_rejects_missing_extension_executable(self):
        path = self.make("ios")
        with zipfile.ZipFile(path) as old:
            entries = {i.filename: old.read(i) for i in old.infolist() if not i.filename.endswith(".appex/Extension")}
        with zipfile.ZipFile(path, "w") as new:
            for name, value in entries.items(): new.writestr(name, value)
        with self.assertRaisesRegex(ValueError, "extension"):
            inspect_archive(path, "ios", self.bundle)


if __name__ == "__main__":
    unittest.main()
