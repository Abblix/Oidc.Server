"""Write a CycloneDX 1.6 and an SPDX 3.0.1 SBOM for every package a release run packed, and check them.

  generate <packages> <output> <work>   for each <packages>/*.nupkg, restores a project that installs that package,
                                        with every Abblix package taken from <packages>, and writes
                                        <output>/<id>.<version>.cdx.json and .spdx.json from the one list NuGet
                                        resolved. <work> is an empty scratch folder outside the checkout.
  check <packages> <sboms> <work>       refuses unless every package has both files, each valid against its
                                        specification's schema, describing that package, listing the same names
                                        and versions, and depending directly on what the package's nuspec declares.

Both formats come from the list a consumer's restore produces rather than from the library's own project, whose
references include build-only packages and projects that ship inside another package.
"""

import hashlib
import json
import re
import subprocess
import sys
import urllib.request
import uuid
import zipfile
import xml.etree.ElementTree as ElementTree
from datetime import datetime, timezone
from pathlib import Path

SUPPLIER = "Abblix LLP"
OWN_LICENCE_FILE = "LICENSE.md"
OWN_LICENCE_NAME = "Abblix OIDC Server License Agreement"
OWN_LICENCE_REF = "LicenseRef-Abblix-OIDC-Server"
SPDX_CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

# The specifications' own schemas, at a released version each, refused when their bytes differ
CYCLONEDX_SCHEMAS = "https://raw.githubusercontent.com/CycloneDX/specification/1.6.1/schema/"
SCHEMAS = {
    "bom-1.6.schema.json": (CYCLONEDX_SCHEMAS + "bom-1.6.schema.json",
                            "efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541"),
    "spdx.schema.json": (CYCLONEDX_SCHEMAS + "spdx.schema.json",
                         "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6"),
    "jsf-0.82.schema.json": (CYCLONEDX_SCHEMAS + "jsf-0.82.schema.json",
                             "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae"),
    "spdx-json-schema.json": ("https://spdx.org/schema/3.0.1/spdx-json-schema.json",
                              "582c64e809d5b3ef9bd0c4de13a32391b47b0284a3e8d199569fb96f649234b1"),
}
FIX = ("Skipped step: the SBOMs of the packed packages - fix .github/scripts/release-sbom.py or the package on the "
       "release branch and dispatch the release again")


class Refusal(Exception):
    pass


# Reading a package

def local(element):
    return element.tag.rsplit("}", 1)[-1]


def read_nuspec(data):
    metadata = next(child for child in ElementTree.fromstring(data) if local(child) == "metadata")
    fields = {local(child): child for child in metadata}
    licence, repository = fields.get("license"), fields.get("repository")
    dependencies, frameworks = {}, []
    for child in fields.get("dependencies", []):
        if local(child) == "group":
            frameworks.append(child.get("targetFramework"))
            entries = list(child)
        else:
            entries = [child]
        for entry in entries:
            dependencies.setdefault(entry.get("id"), set()).add(entry.get("version"))
    return {
        "id": fields["id"].text,
        "version": fields["version"].text,
        "licence_type": None if licence is None else licence.get("type"),
        "licence": None if licence is None else licence.text,
        "licence_url": fields["licenseUrl"].text if "licenseUrl" in fields else None,
        "repository": None if repository is None else repository.get("url"),
        "commit": None if repository is None else repository.get("commit"),
        "frameworks": frameworks,
        "dependencies": dependencies,
    }


def read_packages(folder):
    packages = []
    for path in sorted(Path(folder).glob("*.nupkg")):
        with zipfile.ZipFile(path) as archive:
            name = next(entry for entry in archive.namelist() if entry.endswith(".nuspec") and "/" not in entry)
            packages.append(read_nuspec(archive.read(name)))
    if not packages:
        raise Refusal(f"{folder} holds no .nupkg, so there is nothing to describe")
    return packages


def moniker(framework):
    """The TargetFramework a project names for a nuspec's dependency group"""
    match = re.fullmatch(r"\.NETStandard(\d+\.\d+)", framework or "")
    if match:
        return "netstandard" + match.group(1)
    if re.fullmatch(r"net(standard)?\d+\.\d+", framework or ""):
        return framework
    raise Refusal(f"the target framework '{framework}' of a dependency group is not one this script can restore for")


# Resolving what a consumer gets

def restore(packages, folder, work):
    """One consumer project per package and framework, restored together; returns their assets files"""
    work = Path(work).resolve()
    work.mkdir(parents=True, exist_ok=True)
    configuration = ElementTree.Element("configuration")
    sources = ElementTree.SubElement(configuration, "packageSources")
    ElementTree.SubElement(sources, "clear")
    ElementTree.SubElement(sources, "add", key="this-run", value=str(Path(folder).resolve()))
    ElementTree.SubElement(sources, "add", key="nuget.org", value="https://api.nuget.org/v3/index.json")
    mapping = ElementTree.SubElement(configuration, "packageSourceMapping")
    for key, pattern in (("this-run", "Abblix.*"), ("nuget.org", "*")):
        ElementTree.SubElement(ElementTree.SubElement(mapping, "packageSource", key=key), "package", pattern=pattern)
    ElementTree.ElementTree(configuration).write(work / "nuget.config", encoding="utf-8")
    (work / "Directory.Build.props").write_text("<Project />", encoding="utf-8")
    (work / "Directory.Build.targets").write_text("<Project />", encoding="utf-8")
    (work / "Directory.Packages.props").write_text("<Project />", encoding="utf-8")

    solution = ElementTree.Element("Solution")
    assets = {}
    for package in packages:
        frameworks = [moniker(framework) for framework in package["frameworks"]]
        if not frameworks:
            raise Refusal(f"{package['id']}: its nuspec has no dependency group, so no target framework is known")
        for framework in sorted(set(frameworks)):
            name = f"{package['id']}-{framework}"
            project = work / name / f"{name}.csproj"
            project.parent.mkdir(exist_ok=True)
            project.write_text(
                '<Project Sdk="Microsoft.NET.Sdk">'
                f"<PropertyGroup><TargetFramework>{framework}</TargetFramework></PropertyGroup>"
                f'<ItemGroup><PackageReference Include="{package["id"]}" Version="[{package["version"]}]" /></ItemGroup>'
                "</Project>", encoding="utf-8")
            ElementTree.SubElement(solution, "Project", Path=f"{name}/{name}.csproj")
            assets.setdefault(package["id"], []).append(project.parent / "obj" / "project.assets.json")
    ElementTree.ElementTree(solution).write(work / "consumers.slnx", encoding="utf-8")

    # Its own packages folder: a same-numbered package already in the machine's cache is not this run's
    command = ["dotnet", "restore", str(work / "consumers.slnx"), "--packages", str(work / "packages"),
               "--configfile", str(work / "nuget.config")]
    if subprocess.run(command).returncode != 0:
        raise Refusal("a project that installs the packed packages did not restore; NuGet's output above says why")
    return assets, work / "packages"


def resolved_graph(assets_files, package):
    """{(name, version): set of (name, version)} for the package and all it brings, as NuGet resolved it"""
    graph = {}
    for path in assets_files:
        for target in json.loads(Path(path).read_text(encoding="utf-8-sig"))["targets"].values():
            keys = {}
            for key, entry in target.items():
                if entry["type"] != "package":
                    raise Refusal(f"{package['id']}: the restore resolved {key} as a {entry['type']}, not a package")
                name, version = key.split("/")
                keys[name.lower()] = (name, version)
            for key, entry in target.items():
                edges = graph.setdefault(keys[key.split("/")[0].lower()], set())
                edges.update(keys[name.lower()] for name in entry.get("dependencies", {}) if name.lower() in keys)
    if (package["id"], package["version"]) not in graph:
        raise Refusal(f"{package['id']}: the restore did not resolve {package['id']} {package['version']} itself")
    return graph


# Licences

def licence_of(metadata, own):
    """('expression', text) | ('named', name, url) | None when the package states no licence at all"""
    if own:
        if metadata["licence_type"] == "expression":
            return ("expression", metadata["licence"])
        if metadata["licence_type"] == "file" and metadata["licence"] == OWN_LICENCE_FILE:
            return ("named", OWN_LICENCE_NAME, f"{metadata['repository']}/blob/{metadata['commit']}/{OWN_LICENCE_FILE}")
        raise Refusal(f"{metadata['id']}: its nuspec states neither a licence expression nor {OWN_LICENCE_FILE}")
    if metadata["licence_type"] == "expression":
        return ("expression", metadata["licence"])
    name = f"{metadata['id']} {metadata['version']} licence"
    if metadata["licence_type"] == "file":
        return ("named", name, f"https://www.nuget.org/packages/{metadata['id']}/{metadata['version']}/License")
    if metadata["licence_url"]:
        return ("named", name, metadata["licence_url"])
    return None


# The two documents

def purl(name, version):
    return f"pkg:nuget/{name}@{version}"


def cyclonedx_component(key, licence, supplier):
    name, version = key
    component = {"type": "library", "bom-ref": purl(name, version), "name": name, "version": version,
                 "purl": purl(name, version)}
    if supplier:
        component["supplier"] = {"name": supplier}
    if licence and licence[0] == "expression":
        simple = re.fullmatch(r"[A-Za-z0-9.+-]+", licence[1])
        component["licenses"] = [{"license": {"id": licence[1]}} if simple else {"expression": licence[1]}]
    elif licence:
        component["licenses"] = [{"license": {"name": licence[1], "url": licence[2]}}]
    return component


def cyclonedx(package, graph, licences, suppliers, created):
    root = (package["id"], package["version"])
    component = cyclonedx_component(root, licences[root], suppliers.get(root))
    component["externalReferences"] = [{"type": "vcs", "url": package["repository"]}]
    component["pedigree"] = {"commits": [{"uid": package["commit"],
                                          "url": f"{package['repository']}/commit/{package['commit']}"}]}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {"timestamp": created, "supplier": {"name": SUPPLIER}, "component": component},
        "components": [cyclonedx_component(key, licences[key], suppliers.get(key))
                       for key in sorted(graph) if key != root],
        "dependencies": [{"ref": purl(*key), "dependsOn": sorted(purl(*other) for other in graph[key])}
                         for key in sorted(graph)],
    }


def spdx(package, graph, licences, suppliers, created):
    root = (package["id"], package["version"])
    base = f"https://github.com/Abblix/Oidc.Server/spdx/{package['id']}/{package['version']}/{uuid.uuid4()}#"
    info = "_:creationinfo"
    organisation = base + "supplier"

    def element(kind, spdx_id, **fields):
        return {"type": kind, "spdxId": base + spdx_id, "creationInfo": info, **fields}

    def relationship(number, source, kind, targets):
        return element("Relationship", f"relationship-{number}", **{"from": source, "relationshipType": kind,
                                                                     "to": targets})

    ids = {key: f"{base}package-{key[0]}-{key[1]}" for key in graph}
    content, licence_ids = [], {}
    for key in sorted(graph):
        fields = {"name": key[0], "software_packageVersion": key[1], "software_packageUrl": purl(*key),
                  "software_primaryPurpose": "library"}
        if suppliers.get(key):
            fields["suppliedBy"] = organisation
        if key == root:
            fields["externalRef"] = [{"type": "ExternalRef", "externalRefType": "vcs",
                                      "locator": [f"{package['repository']}/commit/{package['commit']}"]}]
        content.append(element("software_Package", f"package-{key[0]}-{key[1]}", **fields))

        licence = licences[key]
        if licence is None:
            continue
        if licence not in licence_ids:
            number = len(licence_ids)
            fields = {"simplelicensing_licenseExpression": licence[1]}
            if licence[0] == "named":
                reference = OWN_LICENCE_REF if licence[1] == OWN_LICENCE_NAME else f"LicenseRef-{number}"
                fields = {"name": licence[1], "simplelicensing_licenseExpression": reference,
                          "simplelicensing_customIdToUri": [
                              {"type": "DictionaryEntry", "key": reference, "value": licence[2]}]}
            licence_ids[licence] = f"{base}licence-{number}"
            content.append(element("simplelicensing_LicenseExpression", f"licence-{number}", **fields))
    number = 0
    for key in sorted(graph):
        if licences[key]:
            content.append(relationship(number, ids[key], "hasDeclaredLicense", [licence_ids[licences[key]]]))
            number += 1
        if graph[key]:
            content.append(relationship(number, ids[key], "dependsOn", sorted(ids[other] for other in graph[key])))
            number += 1

    organisation_element = element("Organization", "supplier", name=SUPPLIER)
    bom = element("software_Sbom", "sbom", rootElement=[ids[root]],
                  element=[organisation] + [entry["spdxId"] for entry in content])
    document = element("SpdxDocument", "document", name=f"{package['id']} {package['version']}",
                       rootElement=[bom["spdxId"]], profileConformance=["core", "software", "simpleLicensing"])
    creation = {"type": "CreationInfo", "@id": info, "specVersion": "3.0.1", "created": created,
                "createdBy": [organisation]}
    return {"@context": SPDX_CONTEXT, "@graph": [creation, organisation_element, document, bom] + content}


def file_names(package):
    return f"{package['id']}.{package['version']}.cdx.json", f"{package['id']}.{package['version']}.spdx.json"


def write_documents(packages, graphs, metadata, output):
    """graphs: {id: graph}; metadata: {(name, version): nuspec fields} for every resolved package"""
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    own = {package["id"] for package in packages}
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for package in packages:
        if not package["repository"] or not package["commit"]:
            raise Refusal(f"{package['id']}: its nuspec names no repository and commit")
        graph = graphs[package["id"]]
        licences = {key: licence_of(metadata[key], key[0] in own) for key in graph}
        suppliers = {key: SUPPLIER for key in graph if key[0] in own}
        for name, build in zip(file_names(package), (cyclonedx, spdx)):
            document = build(package, graph, licences, suppliers, created)
            (output / name).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
            print(f"{name}: {len(graph) - 1} dependencies")


def generate(folder, output, work):
    packages = read_packages(folder)
    assets, cache = restore(packages, folder, work)
    graphs = {package["id"]: resolved_graph(assets[package["id"]], package) for package in packages}
    metadata = {(package["id"], package["version"]): package for package in packages}
    for graph in graphs.values():
        for name, version in graph:
            if (name, version) not in metadata:
                nuspec = cache / name.lower() / version.lower() / f"{name.lower()}.nuspec"
                metadata[name, version] = read_nuspec(nuspec.read_bytes())
    write_documents(packages, graphs, metadata, output)


# The check

def load_schemas(folder):
    """Downloads the schemas not already in <folder>, and returns {name: parsed} once every digest matches"""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    schemas = {}
    for name, (url, digest) in SCHEMAS.items():
        path = folder / name
        if not path.exists():
            with urllib.request.urlopen(url, timeout=60) as response:
                path.write_bytes(response.read())
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != digest:
            raise Refusal(f"the schema {url} does not have the digest this script pins")
        schemas[name] = json.loads(data)
    return schemas


def validators(schemas):
    import jsonschema
    from referencing import Registry, Resource

    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema))
        for name, schema in schemas.items() if name in ("spdx.schema.json", "jsf-0.82.schema.json"))
    return [jsonschema.validators.validator_for(schemas[name])(schemas[name], registry=registry)
            for name in ("bom-1.6.schema.json", "spdx-json-schema.json")]


def cyclonedx_contents(document):
    """(root, {(name, version)}, direct dependencies of the root)"""
    component = document["metadata"]["component"]
    listed = document.get("components", [])
    keys = {entry["bom-ref"]: (entry["name"], entry["version"]) for entry in [component, *listed]}
    direct = {keys[ref] for edge in document.get("dependencies", []) if edge["ref"] == component["bom-ref"]
              for ref in edge.get("dependsOn", [])}
    return (component["name"], component["version"]), set(keys.values()), direct


def spdx_contents(document):
    graph = document["@graph"]
    keys = {entry["spdxId"]: (entry["name"], entry["software_packageVersion"])
            for entry in graph if entry["type"] == "software_Package"}
    bom = next(entry for entry in graph if entry["type"] == "software_Sbom")
    root = bom["rootElement"][0]
    direct = {keys[target] for entry in graph
              if entry["type"] == "Relationship" and entry["relationshipType"] == "dependsOn" and entry["from"] == root
              for target in entry["to"]}
    return keys[root], set(keys.values()), direct


def listed_components(document, form):
    if form == "CycloneDX":
        return document.get("components", [])
    return [entry for entry in document["@graph"] if entry["type"] == "software_Package"]


def floor(version_range):
    """The version a nuspec range starts at, which is the one a consumer's restore takes"""
    return version_range.strip("[]() ").split(",")[0].strip()


def named(keys):
    return ", ".join(sorted(f"{name} {version}" for name, version in keys))


def check_package(package, sboms, validator_pair):
    who = f"{package['id']} {package['version']}"
    declared = {(name.lower(), floor(version)) for name, versions in package["dependencies"].items()
                for version in versions}
    problems, contents = [], {}
    for form, name, validator, read in zip(("CycloneDX", "SPDX"), file_names(package), validator_pair,
                                           (cyclonedx_contents, spdx_contents)):
        path = Path(sboms) / name
        if not path.is_file():
            problems.append(f"{who}: {name} is missing")
            continue
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except ValueError as error:
            problems.append(f"{who}: {name} is not JSON: {error}")
            continue
        errors = sorted(validator.iter_errors(document), key=lambda error: str(error.json_path))
        if errors:
            problems.extend(f"{who}: {name} breaks the {form} schema at {error.json_path}: {error.message[:300]}"
                            for error in errors[:3])
            continue
        try:
            # A package without dependencies lists none in CycloneDX, whose own component is apart from the list
            if not listed_components(document, form) and (declared or form == "SPDX"):
                problems.append(f"{who}: {name} has an empty component list")
                continue
            root, keys, direct = read(document)
        except (KeyError, IndexError, StopIteration) as error:
            problems.append(f"{who}: {name} refers to something it does not hold: {error!r}")
            continue
        if root != (package["id"], package["version"]):
            problems.append(f"{who}: {name} describes {named([root])}")
        contents[form] = keys
        direct = {(dependency.lower(), version) for dependency, version in direct}
        if direct - declared:
            problems.append(f"{who}: {name} depends directly on {named(direct - declared)}, "
                            "which the nuspec does not declare")
        if declared - direct:
            problems.append(f"{who}: {name} lacks the direct dependency {named(declared - direct)} of the nuspec")
    if len(contents) == 2:
        for here, there in (("CycloneDX", "SPDX"), ("SPDX", "CycloneDX")):
            if contents[here] - contents[there]:
                problems.append(f"{who}: {named(contents[here] - contents[there])} is in the {here} file only")
    return problems


def check(folder, sboms, work):
    packages = read_packages(folder)
    validator_pair = validators(load_schemas(work))
    problems = [problem for package in packages for problem in check_package(package, sboms, validator_pair)]
    if problems:
        return problems
    print(f"{len(packages)} packages: each has a valid CycloneDX and SPDX file, listing the same components, with the "
          "direct dependencies of its nuspec")
    return []


def main(arguments):
    commands = {"generate": generate, "check": check}
    if len(arguments) != 4 or arguments[0] not in commands:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        problems = commands[arguments[0]](*arguments[1:]) or []
    except Refusal as refusal:
        problems = [str(refusal)]
    for problem in problems:
        print(f"::error title=SBOM::{problem}. {FIX}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
