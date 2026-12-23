"""Every refusal of release-sbom.py, each driven on packages and documents made for it.

Run: python -I .github/scripts/test_release_sbom.py (needs the packages of workflows/requirements/release-sbom.txt, and
the network for the schemas unless SBOM_SCHEMAS names a folder already holding them).
"""

import contextlib
import http.client
import importlib.util
import io
import json
import os
import subprocess
import tempfile
import unittest
import urllib.error
import zipfile
from pathlib import Path
from unittest import mock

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

    def described(self, key):
        """(CycloneDX component, SPDX package, SPDX licence elements of the package, SPDX supplier names)"""
        document = json.loads((self.folder / f"{key[0]}.{key[1]}.cdx.json").read_text(encoding="utf-8"))
        graph = json.loads((self.folder / f"{key[0]}.{key[1]}.spdx.json").read_text(encoding="utf-8"))["@graph"]
        by_id = {entry["spdxId"]: entry for entry in graph if "spdxId" in entry}
        package = self.element({"@graph": graph}, key[0])
        licences = [by_id[target] for entry in graph
                    if entry.get("relationshipType") == "hasDeclaredLicense" and entry["from"] == package["spdxId"]
                    for target in entry["to"]]
        return document["metadata"]["component"], package, licences, by_id.get(package.get("suppliedBy"), {}).get("name")

    def assert_origin(self, component, package, supplier):
        self.assertEqual({"name": "Abblix LLP"}, component["supplier"])
        self.assertEqual("Abblix LLP", supplier)
        self.assertEqual([{"type": "vcs", "url": REPOSITORY, "comment": "commit abc123"}],
                         component["externalReferences"])
        self.assertNotIn("pedigree", component)
        self.assertEqual([{"type": "ExternalRef", "externalRefType": "vcs", "locator": [f"{REPOSITORY}/commit/abc123"]}],
                         package["externalRef"])

    def test_an_own_license_file_package_is_described_in_both(self):
        component, package, licences, supplier = self.described(ROOT)
        url = f"{REPOSITORY}/blob/abc123/LICENSE.md"
        self.assertEqual([{"license": {"name": "Abblix OIDC Server License Agreement", "url": url}}],
                         component["licenses"])
        [licence] = licences
        self.assertEqual("Abblix OIDC Server License Agreement", licence["name"])
        self.assertEqual("LicenseRef-Abblix-OIDC-Server", licence["simplelicensing_licenseExpression"])
        self.assertEqual([{"type": "ExternalRef", "externalRefType": "license", "locator": [url]}],
                         licence["externalRef"])
        self.assertNotIn("simplelicensing_customIdToUri", licence)
        self.assert_origin(component, package, supplier)

    def test_an_apache_package_is_described_in_both(self):
        component, package, licences, supplier = self.described(BARE)
        self.assertEqual([{"license": {"id": "Apache-2.0"}}], component["licenses"])
        self.assertEqual(["Apache-2.0"], [licence["simplelicensing_licenseExpression"] for licence in licences])
        self.assertNotIn("externalRef", licences[0])
        self.assert_origin(component, package, supplier)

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

    def test_a_package_without_repository_or_commit(self):
        for missing in ("repository", "commit"):
            package = dict(self.packages[0], **{missing: None})
            with self.assertRaisesRegex(sbom.Refusal, "names no repository and commit"):
                sbom.write_documents([package], {}, {}, self.folder)

    def test_an_unreachable_schema_site_asks_for_a_re_run(self):
        for failure in (urllib.error.URLError("unreachable"), http.client.IncompleteRead(b"")):
            errors = io.StringIO()
            with tempfile.TemporaryDirectory() as empty, contextlib.redirect_stderr(errors), \
                    mock.patch.object(sbom.urllib.request, "urlopen", side_effect=failure):
                status = sbom.main(["check", str(self.folder), str(self.folder), empty])
            self.assertEqual(1, status)
            self.assertIn("could not be downloaded", errors.getvalue())
            self.assertIn("https://raw.githubusercontent.com/CycloneDX/specification/", errors.getvalue())
            self.assertIn("Skipped step: the download of the schemas - re-run this job", errors.getvalue())
            self.assertNotIn("release-sbom.py", errors.getvalue())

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
        for framework in ("uap10.0", ".NETStandard2.0", "netstandard2.0"):
            with self.assertRaisesRegex(sbom.Refusal, framework):
                sbom.moniker(framework)
        self.assertEqual("net11.0", sbom.moniker("net11.0"))

    def test_a_package_without_a_dependency_group(self):
        package = sbom.read_nuspec(nuspec(*ROOT))
        package["frameworks"] = []
        with tempfile.TemporaryDirectory() as work, self.assertRaisesRegex(sbom.Refusal, "has no dependency group"):
            sbom.restore([package], work, work)

    def test_a_failed_restore(self):
        package = sbom.read_nuspec(nuspec(*ROOT))
        failed = subprocess.CompletedProcess([], returncode=1)
        with tempfile.TemporaryDirectory() as work, mock.patch.object(sbom.subprocess, "run", return_value=failed), \
                self.assertRaisesRegex(sbom.Refusal, "did not restore") as raised:
            sbom.restore([package], work, work)
        self.assertIn("re-run this job when NuGet's output above names a source it could not reach", raised.exception.step)
        self.assertIn("otherwise fix .github/scripts/release-sbom.py", raised.exception.step)


if __name__ == "__main__":
    unittest.main()
