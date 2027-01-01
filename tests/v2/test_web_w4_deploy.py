#!/usr/bin/env python3
"""W4 web-deploy tests: Pages workflow, lockfile, favicon, index page.

pytest-compatible (functions named ``test_*``), also runnable directly:

    python -B tests/v2/test_web_w4_deploy.py

Every check is static and read-only: the workflow file
(``.github/workflows/deploy-web.yml``), ``web/package-lock.json``,
``web/public/favicon.svg`` and ``web/index.html`` are read from disk and
asserted, and the W3 auditor's ``check_dist`` is exercised against a
synthetic temporary dist tree (favicon.svg allowed at the dist root
while the strict four-JSON rule under ``dist/data`` still holds).
No build, npm, pytest, testbed or git command is run.
"""
import importlib.util
import json
import re
import shutil
import sys
import tempfile
from html.parser import HTMLParser
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
WORKFLOW = REPO / ".github" / "workflows" / "deploy-web.yml"
AUDITOR = REPO / "scripts" / "v2_web_audit.py"
PACKAGE_JSON = REPO / "web" / "package.json"
PACKAGE_LOCK = REPO / "web" / "package-lock.json"
INDEX_HTML = REPO / "web" / "index.html"
FAVICON = REPO / "web" / "public" / "favicon.svg"

EXPECTED_DIST_DATA_JSONS = (
    "holdout_replay.json",
    "models_v2_bundle.json",
    "receipts_summary.json",
    "sample_flows.json",
)


def _workflow_text():
    assert WORKFLOW.is_file(), "workflow missing: %s" % WORKFLOW
    return WORKFLOW.read_text(encoding="utf-8")


def _load_auditor():
    sys.dont_write_bytecode = True
    spec = importlib.util.spec_from_file_location(
        "v2_web_audit_under_test_w4", str(AUDITOR))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_workflow_triggers_permissions_concurrency():
    text = _workflow_text()

    # Triggers: push to main, path-filtered, plus manual dispatch.
    assert "push:" in text
    assert "- main" in text
    for path in (
            "web/**",
            "scripts/v2_export_web_bundle.py",
            "scripts/v2_web_audit.py",
            ".github/workflows/deploy-web.yml"):
        assert path in text, path
    assert "workflow_dispatch" in text

    # Least-privilege Pages permissions.
    for permission in ("contents: read", "pages: write", "id-token: write"):
        assert permission in text, permission

    # Serialized Pages deploys: never cancel an in-flight deploy.
    assert "group: pages" in text
    assert "cancel-in-progress: false" in text


def test_workflow_build_and_deploy_jobs():
    text = _workflow_text()

    assert "build-and-verify:" in text
    assert "deploy:" in text
    assert text.count("runs-on: ubuntu-latest") >= 2

    # Toolchain: checkout, Node 24 with the web lockfile cache, Python 3.11.
    assert "actions/checkout@v4" in text
    assert "actions/setup-node@v4" in text
    assert "node-version: '24'" in text
    assert "cache: npm" in text
    assert "cache-dependency-path: web/package-lock.json" in text
    assert "actions/setup-python@v5" in text
    assert "python-version: '3.11'" in text

    # Web pipeline, then the root audit of the built dist.
    assert "working-directory: web" in text
    for command in ("npm ci", "npm run typecheck", "npm test",
                    "npm run build"):
        assert command in text, command
    assert "python3 scripts/v2_web_audit.py --dist web/dist" in text

    # Pages: configure, upload web/dist, deploy from the github-pages env.
    assert "actions/configure-pages@v5" in text
    assert "actions/upload-pages-artifact@v3" in text
    assert "path: web/dist" in text
    assert "needs: build-and-verify" in text
    assert "name: github-pages" in text
    assert "actions/deploy-pages@v4" in text

    # Step order: install -> typecheck -> test -> build -> audit ->
    # configure -> upload, all inside build-and-verify before deploy.
    markers = (
        "actions/checkout@v4",
        "actions/setup-node@v4",
        "actions/setup-python@v5",
        "npm ci",
        "npm run typecheck",
        "npm test",
        "npm run build",
        "python3 scripts/v2_web_audit.py --dist web/dist",
        "actions/configure-pages@v5",
        "actions/upload-pages-artifact@v3",
    )
    positions = []
    for marker in markers:
        position = text.find(marker)
        assert position >= 0, marker
        positions.append(position)
    assert positions == sorted(positions), positions
    assert text.find("build-and-verify:") < text.find("actions/deploy-pages@v4")


def test_package_lock_matches_package_json():
    assert PACKAGE_JSON.is_file()
    assert PACKAGE_LOCK.is_file()
    package = json.loads(PACKAGE_JSON.read_text(encoding="utf-8"))
    lock = json.loads(PACKAGE_LOCK.read_text(encoding="utf-8"))

    assert lock["lockfileVersion"] == 3
    assert lock["name"] == package["name"]
    root_entry = lock["packages"][""]
    assert root_entry["name"] == package["name"]
    assert root_entry["version"] == package["version"] == lock["version"]
    assert root_entry.get("dependencies") == package.get("dependencies")
    assert root_entry.get("devDependencies") == package.get("devDependencies")
    assert len(lock["packages"]) > 1

    for script in ("typecheck", "test", "build"):
        assert script in package["scripts"], script


def test_favicon_source_exists_and_is_svg():
    assert FAVICON.is_file(), "favicon missing: %s" % FAVICON
    raw = FAVICON.read_bytes()
    assert len(raw) > 0
    text = raw.decode("utf-8")
    assert text.strip().startswith("<svg"), text[:80]
    assert "</svg>" in text
    assert 'xmlns="http://www.w3.org/2000/svg"' in text


class _IndexParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.metas = []
        self.links = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "meta":
            self.metas.append(attr)
        elif tag == "link":
            self.links.append(attr)
        elif tag == "script":
            self.scripts.append(attr)


def _meta_by_name(metas, key):
    for meta in metas:
        if meta.get("name") == key:
            return meta
    return None


def _meta_by_property(metas, key):
    for meta in metas:
        if meta.get("property") == key:
            return meta
    return None


def test_index_html_links_and_meta():
    assert INDEX_HTML.is_file()
    text = INDEX_HTML.read_text(encoding="utf-8")

    title = re.search(r"<title>(.*?)</title>", text, re.DOTALL)
    assert title is not None and "OrthoGuard-XDP" in title.group(1)

    parser = _IndexParser()
    parser.feed(text)

    assert any("charset" in meta for meta in parser.metas)
    viewport = _meta_by_name(parser.metas, "viewport")
    assert viewport is not None and viewport.get("content")
    description = _meta_by_name(parser.metas, "description")
    assert description is not None and description.get("content")
    theme_color = _meta_by_name(parser.metas, "theme-color")
    assert theme_color is not None and theme_color.get("content")
    assert _meta_by_property(parser.metas, "og:title") is not None

    # Relative favicon link: resolves under any mount path (the Vite
    # base is /OrthoGuard-XDP/), and the target ships from web/public.
    icons = [link for link in parser.links if link.get("rel") == "icon"]
    assert len(icons) == 1, icons
    href = icons[0].get("href") or ""
    assert href == "favicon.svg", href
    assert not href.startswith("/") and "://" not in href
    assert icons[0].get("type") == "image/svg+xml"
    assert (REPO / "web" / "public" / href).is_file()

    assert any(script.get("src") == "/src/main.tsx"
               for script in parser.scripts), parser.scripts


def test_audit_allows_favicon_while_keeping_strict_dist_rules():
    module = _load_auditor()
    with tempfile.TemporaryDirectory() as td:
        dist = Path(td) / "dist"
        (dist / "data").mkdir(parents=True)
        (dist / "assets").mkdir()
        (dist / "assets" / "app.js").write_bytes(b"console.log('ok');\n")
        for name in EXPECTED_DIST_DATA_JSONS:
            shutil.copyfile(REPO / "web" / "public" / "data" / name,
                            dist / "data" / name)

        info, failures = module.check_dist(REPO, dist)
        assert failures == [], failures
        assert info["dist_has_favicon"] is False, info
        assert info["dist_data_jsons"] == sorted(EXPECTED_DIST_DATA_JSONS), info
        assert 0 < info["gzipped_js_bytes"] <= 150 * 1024, info

        # favicon.svg at the dist root (copied from web/public by Vite)
        # is explicitly allowed and changes nothing else.
        shutil.copyfile(FAVICON, dist / "favicon.svg")
        info, failures = module.check_dist(REPO, dist)
        assert failures == [], failures
        assert info["dist_has_favicon"] is True, info

        # The strict four-JSON rule under dist/data still holds.
        (dist / "data" / "extra.json").write_text("{}\n", encoding="utf-8")
        info, failures = module.check_dist(REPO, dist)
        assert failures, "extra dist/data JSON must fail"
        assert any("dist/data" in failure for failure in failures), failures


def main():
    fns = [(k, v) for k, v in sorted(globals().items())
           if k.startswith("test_") and callable(v)]
    passed, failed = [], []
    for name, fn in fns:
        try:
            fn()
            print("TEST %-58s PASS" % name)
            passed.append(name)
        except BaseException as exc:  # noqa: BLE001 - report and continue
            print("TEST %-58s FAIL  %s: %s"
                  % (name, type(exc).__name__, exc))
            failed.append(name)
    print("SUMMARY: %d passed, %d failed" % (len(passed), len(failed)))
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
