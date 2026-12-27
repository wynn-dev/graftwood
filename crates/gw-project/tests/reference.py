"""Reduce Xcode 27.3 output for the two pinned checkouts. Run in the fixture directory."""
import fnmatch
import hashlib
import json
from pathlib import Path
import re
import subprocess


def read(path):
    return json.loads(Path(path).read_text())


def file_lists(project):
    cache = Path("index/Build/Intermediates.noindex/XCBuildData/PIFCache")
    model, = [p for p in map(read, (cache / "project").glob("*"))
              if Path(p["path"]).name == project + ".xcodeproj"]
    targets = [read(cache / "target" / (key + "-json")) for key in model["targets"]]
    paths = {t["guid"]: ["$(BUILT_PRODUCTS_DIR)/" + t["productReference"]["name"]]
             for t in targets}

    def visit(item, base):
        tree = item["sourceTree"]
        if tree != "<group>":
            base = Path() if tree == "SOURCE_ROOT" else Path(f"$({tree})")
        path = base / item.get("path", "")
        result = [str(path)]
        if "children" in item:
            result = [s for child in item["children"] for s in visit(child, path)]
        paths[item["guid"]] = result
        return result

    visit(model["groupTree"], Path())
    out = {}
    for target in targets:
        phases = []
        for phase in target["buildPhases"]:
            files = []
            for entry in phase.get("buildFiles", []):
                ref = entry.get("targetReference") or entry["fileReference"]
                if ref.startswith("PACKAGE-PRODUCT:"):
                    files.append(ref.split(".")[-1])
                else:
                    files.extend(paths[ref])
            phases.append([phase["type"].split(".")[-1], sorted(files)])
        out[target["name"]] = phases
    scheme, index = ("NetNewsWire-iOS", "ios.index") if project == "NetNewsWire" else ("IceCubesApp", "ice.index")
    indexed = {str(Path(p).relative_to(Path(project).resolve())) for p in read(index)[scheme]
               if p.endswith((".swift", ".m"))}
    assert indexed == set(dict(out[scheme])["sources"])
    return out


def config_keys(path):
    keys = set()
    for line in path.read_text().splitlines():
        if match := re.match(r'#include\?? "(.*)"', line):
            child = path.parent / match[1]
            if child.exists():
                keys.update(config_keys(child))
        elif match := re.match(r'(\w+(?:\[.*?\])?)\s*=', line):
            keys.add(match[1])
    return keys


def settings(project, config):
    pbx = Path(project, project + ".xcodeproj", "project.pbxproj")
    data = json.loads(subprocess.check_output(["plutil", "-convert", "json", "-o", "-", pbx]))
    objects = data["objects"]
    root = objects[data["rootObject"]]

    def keys(item):
        ids = objects[item["buildConfigurationList"]]["buildConfigurations"]
        obj, = [objects[i] for i in ids if objects[i]["name"] == config]
        result = set(obj["buildSettings"])
        if "baseConfigurationReference" in obj:
            result.update(config_keys(Path(project, objects[obj["baseConfigurationReference"]]["path"])))
        if "baseConfigurationReferenceAnchor" in obj:
            base = objects[obj["baseConfigurationReferenceAnchor"]]["path"]
            result.update(config_keys(Path(project, base, obj["baseConfigurationReferenceRelativePath"])))
        return result

    rows = {r["target"]: r["buildSettings"] for r in read(f"{project}.{config}.json")}
    out = {}
    for ident in root["targets"]:
        target = objects[ident]
        name = target["name"]
        raw = rows[name]
        values = {}
        for key in keys(root) | keys(target) | {"CURRENT_PROJECT_VERSION"}:
            if "[" in key:
                key, condition = key.rstrip("]").split("[sdk=")
                if not fnmatch.fnmatch(raw["SDK_NAME"], condition):
                    continue
            value = raw.get(key, "").strip()
            if key == "SDKROOT":
                value = raw["PLATFORM_NAME"]
            if key in ("TEST_HOST", "BUNDLE_LOADER"):
                value = value.replace(raw["BUILT_PRODUCTS_DIR"], "$(BUILT_PRODUCTS_DIR)")
            if key == "OTHER_SWIFT_FLAGS":
                value = re.sub(r" -plugin-path /[^ ]+/plugins/testing", " -plugin-path $(TESTING_PLUGINS)", value)
            assert "/Users/" not in value and "/Applications/" not in value
            values[key] = value
        out[name] = values
    return out


for project in ("IceCubesApp", "NetNewsWire"):
    result = read(project + ".list")["project"]
    files = file_lists(project)
    result["phases"] = {
        name: [[kind, len(paths), hashlib.sha256("\n".join(paths).encode()).hexdigest()]
               for kind, paths in phases if paths]
        for name, phases in files.items()
    }
    for config in result["configurations"]:
        rows = settings(project, config)
        common = set.intersection(*(set(row.items()) for row in rows.values()))
        result[config] = {"*": dict(common)}
        for name, row in rows.items():
            result[config][name] = dict(set(row.items()) - common)
    print(json.dumps(result, sort_keys=True))
