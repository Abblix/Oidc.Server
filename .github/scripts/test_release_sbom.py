"""Every refusal of release-sbom.py, each driven on packages and documents made for it.

Run: python -I .github/scripts/test_release_sbom.py (needs the packages of workflows/requirements/release-sbom.txt, and
the network for the schemas unless SBOM_SCHEMAS names a folder already holding them).
"""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
import zipfile
from pathlib import Path

SCRIPT = Path(__file__).with_name("release-sbom.py")
spec = importlib.util.spec_from_file_location("release_sbom", SCRIPT)
sbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sbom)

REPOSITORY = "https://github.com/Abblix/Oidc.Server"
ROOT, SIBLING, BARE = ("Abblix.Root", "3.3.0"), ("Abblix.Sibling", "3.3.0"), ("Abblix.Bare", "3.3.0")
THIRD, DEEP = ("Some.Third", "1.2.0"), ("Some.Deep", "4.0.0")


def nuspec(name, version, dependencies=(), licence='<license type="expression">Apache-2.0</license>'):
    entries = "".join(f'<dependency id="{other}" version="{floor}" />' for other, floor in dependencies)
    return (f'<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>{name}</id>'
            f'<version>{version}</version>{licence}<repository type="git" url="{REPOSITORY}" commit="abc123" />'
            f'<dependencies><group targetFramework="net11.0">{entries}</group></dependencies></metadata></package>')


PACKED = {
    ROOT: nuspec(*ROOT, [SIBLING, THIRD], '<license type="file">LICENSE.md</license>'),
    SIBLING: nuspec(*SIBLING),
    BARE: nuspec(*BARE),
}
GRAPHS = {
    ROOT[0]: {ROOT: {SIBLING, THIRD}, SIBLING: set(), THIRD: {DEEP}, DEEP: set()},
    SIBLING[0]: {SIBLING: set()},
    BARE[0]: {BARE: set()},
}


class CheckRefusals(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.shared = tempfile.TemporaryDirectory()
        cls.schemas = os.environ.get("SBOM_SCHEMAS") or cls.shared.name
        cls.validators = sbom.validators(sbom.load_schemas(cls.schemas))

    @classmethod
    def tearDownClass(cls):
        cls.shared.cleanup()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        for key, text in PACKED.items():
            with zipfile.ZipFile(self.folder / f"{key[0]}.{key[1]}.nupkg", "w") as archive:
                archive.writestr(f"{key[0]}.nuspec", text)
        self.packages = sbom.read_packages(self.folder)
        metadata = {(package["id"], package["version"]): package for package in self.packages}
        for key in (THIRD, DEEP):
            metadata[key] = sbom.read_nuspec(nuspec(*key, licence='<license type="expression">MIT</license>'))
        with contextlib.redirect_stdout(io.StringIO()):
            sbom.write_documents(self.packages, GRAPHS, metadata, self.folder)

    def problems(self):
        return [problem for package in self.packages
                for problem in sbom.check_package(package, self.folder, self.validators)]

    def refused(self, *expected):
        problems = self.problems()
        for text in expected:
            self.assertTrue(any(text in problem for problem in problems), f"no problem says '{text}': {problems}")

    def edit(self, name, change):
        path = self.folder / name
        document = json.loads(path.read_text(encoding="utf-8"))
        change(document)
        path.write_text(json.dumps(document), encoding="utf-8")

    def cdx(self, change, key=ROOT):
        self.edit(f"{key[0]}.{key[1]}.cdx.json", change)

    def spdx(self, change, key=ROOT):
        self.edit(f"{key[0]}.{key[1]}.spdx.json", change)

    @staticmethod
    def element(document, name):
        return next(entry for entry in document["@graph"]
                    if entry["type"] == "software_Package" and entry["name"] == name)

    def test_the_generated_files_pass(self):
        self.assertEqual([], self.problems())

    def test_missing_files(self):
        (self.folder / "Abblix.Root.3.3.0.cdx.json").unlink()
        (self.folder / "Abblix.Bare.3.3.0.spdx.json").unlink()
        self.refused("Abblix.Root 3.3.0: Abblix.Root.3.3.0.cdx.json is missing",
                     "Abblix.Bare 3.3.0: Abblix.Bare.3.3.0.spdx.json is missing")

    def test_not_json(self):
        (self.folder / "Abblix.Root.3.3.0.spdx.json").write_text("{", encoding="utf-8")
        self.refused("Abblix.Root.3.3.0.spdx.json is not JSON")

    def test_cyclonedx_schema(self):
        self.cdx(lambda document: document["components"][0].update(type="package"))
        self.refused("Abblix.Root.3.3.0.cdx.json breaks the CycloneDX schema at $.components[0].type")

    def test_spdx_schema(self):
        self.spdx(lambda document: self.element(document, "Some.Deep").update(software_primaryPurpose="package"))
        self.refused("Abblix.Root.3.3.0.spdx.json breaks the SPDX schema")

    def test_empty_component_list(self):
        self.cdx(lambda document: document.update(components=[], dependencies=[]))
        self.spdx(lambda document: document.update(
            {"@graph": [e for e in document["@graph"] if e["type"] != "software_Package"]}), BARE)
        self.refused("Abblix.Root.3.3.0.cdx.json has an empty component list",
                     "Abblix.Bare.3.3.0.spdx.json has an empty component list")

    def test_another_package_described(self):
        self.cdx(lambda document: document["metadata"]["component"].update(version="3.2.0"))
        self.refused("Abblix.Root.3.3.0.cdx.json describes Abblix.Root 3.2.0")

    def test_dangling_reference(self):
        self.cdx(lambda document: document["components"].pop(0))
        self.refused("Abblix.Root.3.3.0.cdx.json refers to something it does not hold")

    def test_entry_in_cyclonedx_only(self):
        self.spdx(lambda document: self.element(document, "Some.Deep").update(software_packageVersion="4.0.1"))
        self.refused("Abblix.Root 3.3.0: Some.Deep 4.0.0 is in the CycloneDX file only",
                     "Abblix.Root 3.3.0: Some.Deep 4.0.1 is in the SPDX file only")

    def test_direct_dependency_missing(self):
        def drop(document):
            edge = next(e for e in document["dependencies"] if e["ref"] == sbom.purl(*ROOT))
            edge["dependsOn"].remove(sbom.purl(*THIRD))
        self.cdx(drop)
        self.refused("Abblix.Root.3.3.0.cdx.json lacks the direct dependency some.third 1.2.0 of the nuspec")

    def test_direct_dependency_undeclared(self):
        def add(document):
            edge = next(e for e in document["@graph"]
                        if e.get("relationshipType") == "dependsOn" and e["from"].endswith("Abblix.Root-3.3.0"))
            edge["to"].append(self.element(document, "Some.Deep")["spdxId"])
        self.spdx(add)
        self.refused("Abblix.Root.3.3.0.spdx.json depends directly on some.deep 4.0.0, which the nuspec does not "
                     "declare")

    def test_a_refusal_fails_the_command(self):
        (self.folder / "Abblix.Root.3.3.0.cdx.json").unlink()
        errors = io.StringIO()
        with contextlib.redirect_stderr(errors):
            status = sbom.main(["check", str(self.folder), str(self.folder), str(self.schemas)])
        self.assertEqual(1, status)
        self.assertIn("::error title=SBOM::Abblix.Root 3.3.0: Abblix.Root.3.3.0.cdx.json is missing", errors.getvalue())

    def test_no_package(self):
        with tempfile.TemporaryDirectory() as empty, self.assertRaisesRegex(sbom.Refusal, "holds no .nupkg"):
            sbom.read_packages(empty)

    def test_schema_with_another_digest(self):
        with tempfile.TemporaryDirectory() as folder:
            Path(folder, "bom-1.6.schema.json").write_text("{}", encoding="utf-8")
            with self.assertRaisesRegex(sbom.Refusal, "does not have the digest"):
                sbom.load_schemas(folder)


class GenerateRefusals(unittest.TestCase):
    def assets(self, entries):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        path = Path(temporary.name, "project.assets.json")
        path.write_text(json.dumps({"targets": {"net11.0": entries}}), encoding="utf-8")
        return [path]

    def test_the_graph_is_what_was_resolved(self):
        assets = self.assets({"Abblix.Root/3.3.0": {"type": "package", "dependencies": {"some.third": "1.0.0"}},
                              "Some.Third/1.2.0": {"type": "package"}})
        self.assertEqual({ROOT: {THIRD}, THIRD: set()},
                         sbom.resolved_graph(assets, {"id": ROOT[0], "version": ROOT[1]}))

    def test_a_project_reference(self):
        assets = self.assets({"Abblix.Root/3.3.0": {"type": "project"}})
        with self.assertRaisesRegex(sbom.Refusal, "as a project, not a package"):
            sbom.resolved_graph(assets, {"id": ROOT[0], "version": ROOT[1]})

    def test_the_package_itself_not_resolved(self):
        assets = self.assets({"Abblix.Root/3.2.0": {"type": "package"}})
        with self.assertRaisesRegex(sbom.Refusal, "did not resolve Abblix.Root 3.3.0 itself"):
            sbom.resolved_graph(assets, {"id": ROOT[0], "version": ROOT[1]})

    def test_own_licence_that_is_neither(self):
        metadata = sbom.read_nuspec(nuspec(*ROOT, licence='<license type="file">OTHER.md</license>'))
        with self.assertRaisesRegex(sbom.Refusal, "neither a licence expression nor LICENSE.md"):
            sbom.licence_of(metadata, own=True)

    def test_third_party_licences_are_never_given_an_id_they_do_not_state(self):
        url = sbom.read_nuspec(nuspec(*THIRD, licence="<licenseUrl>https://example.org/terms</licenseUrl>"))
        self.assertEqual(("named", "Some.Third 1.2.0 licence", "https://example.org/terms"),
                         sbom.licence_of(url, own=False))
        self.assertIsNone(sbom.licence_of(sbom.read_nuspec(nuspec(*THIRD, licence="")), own=False))

    def test_a_framework_it_cannot_restore_for(self):
        with self.assertRaisesRegex(sbom.Refusal, "uap10.0"):
            sbom.moniker("uap10.0")
        self.assertEqual("netstandard2.0", sbom.moniker(".NETStandard2.0"))


if __name__ == "__main__":
    unittest.main()
