"""Step 7 of the extensibility plan: the pinned tool lock, the verifying installer, `redops tools`, the updater."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import tarfile
import zipfile
from pathlib import Path

import pytest
from typer.testing import CliRunner

from redops.toolchain import installer, lock

ROOT = Path(__file__).resolve().parent.parent


def tar_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def pin_for(archive_bytes: bytes, archive="tar.gz", member="tool", name="tool", **over):
    sha = hashlib.sha256(archive_bytes).hexdigest()
    data = {"schema": 1, "tools": {name: {
        "repo": "o/r", "binary": over.get("binary", name), "archive": archive, "member": member, "version": "1.0.0",
        "assets": {"linux-amd64": {"url": "https://github.com/o/r/releases/download/v1.0.0/x", "sha256": sha}}}}}
    return lock.parse(data)[name]


# ── the lock file ──────────────────────────────────────────────────────────

def test_the_shipped_lock_parses_and_ffuf_matches_the_test_image():
    pins = lock.load()
    assert {"ffuf", "httpx", "subfinder", "dnsx", "nuclei"} <= set(pins)
    ffuf = pins["ffuf"]
    docker = (ROOT / "Dockerfile.test").read_text()
    assert ffuf.version == re.search(r"ARG FFUF_VERSION=(\S+)", docker).group(1)
    assert ffuf.assets["linux-amd64"].sha256 == re.search(r"FFUF_SHA256_AMD64=(\w+)", docker).group(1)
    assert ffuf.assets["linux-arm64"].sha256 == re.search(r"FFUF_SHA256_ARM64=(\w+)", docker).group(1)


def test_every_pinned_entry_has_a_hash_for_each_url_and_a_name_in_the_url():
    for pin in lock.load().values():
        assert pin.pinned == bool(pin.assets)
        for asset in pin.assets.values():
            assert pin.version in asset.url and pin.repo in asset.url


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d.update(schema=2), "schema"),
    (lambda d: d["tools"].update({"Bad Name": {}}), "valid tool name"),
    (lambda d: d["tools"]["t"].update(bogus=1), "unknown keys"),
    (lambda d: d["tools"]["t"].update(archive="rar"), "archive must be"),
    (lambda d: d["tools"]["t"].update(member="../evil"), "plain file name"),
    (lambda d: d["tools"]["t"].update(binary="a/b"), "plain file name"),
    (lambda d: d["tools"]["t"].update(repo="nonsense"), "owner/name"),
    (lambda d: d["tools"]["t"].update(version="v1; rm"), "not valid"),
    (lambda d: d["tools"]["t"]["assets"]["linux-amd64"].update(sha256="abc"), "64 lowercase"),
    (lambda d: d["tools"]["t"]["assets"]["linux-amd64"].update(url="http://github.com/x"), "https"),
    (lambda d: d["tools"]["t"]["assets"]["linux-amd64"].update(url="https://evil.test/x"), "https"),
    (lambda d: d["tools"]["t"]["assets"]["linux-amd64"].update(url="https://github.com:8443/x"), "https"),
    (lambda d: d["tools"]["t"]["assets"]["linux-amd64"].update(extra=1), "exactly url and sha256"),
    (lambda d: d["tools"]["t"]["assets"].update({"plan9-386": {}}), "unknown platform"),
    (lambda d: d["tools"]["t"].update(version=""), "no version"),
])
def test_a_bad_lock_is_refused_with_a_reason(mutate, message):
    data = {"schema": 1, "tools": {"t": {"repo": "o/r", "archive": "zip", "version": "1.0",
            "assets": {"linux-amd64": {"url": "https://github.com/o/r/x", "sha256": "0" * 64}}}}}
    mutate(data)
    with pytest.raises(lock.LockError, match=message):
        lock.parse(data)


def test_the_platform_name_is_normalised(monkeypatch):
    import platform
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(platform, "machine", lambda: "aarch64")
    assert lock.current_platform() == "linux-arm64"
    monkeypatch.setattr(platform, "machine", lambda: "x86_64")
    assert lock.current_platform() == "linux-amd64"


# ── installing ─────────────────────────────────────────────────────────────

def test_a_matching_download_is_installed_executable_and_replaces_an_older_copy(tmp_path):
    archive = tar_bytes({"README": b"x", "pkg/tool": b"#!/bin/sh\necho 1\n"})
    (tmp_path / "tool").write_bytes(b"old")
    result = installer.install(pin_for(archive), plat="linux-amd64", fetcher=lambda url: archive, directory=tmp_path)
    assert result.status == "installed" and result.path == tmp_path / "tool"
    assert (tmp_path / "tool").read_bytes() == b"#!/bin/sh\necho 1\n"
    assert (tmp_path / "tool").stat().st_mode & stat.S_IXUSR
    assert [p.name for p in tmp_path.iterdir()] == ["tool"]          # no temporary files left


def test_a_zip_archive_installs_too(tmp_path):
    archive = zip_bytes({"httpx": b"binary"})
    result = installer.install(pin_for(archive, "zip", "httpx", "httpx"), plat="linux-amd64",
                               fetcher=lambda url: archive, directory=tmp_path)
    assert result.status == "installed" and (tmp_path / "httpx").read_bytes() == b"binary"


def test_a_checksum_mismatch_installs_nothing_and_does_not_open_the_archive(tmp_path):
    good = tar_bytes({"tool": b"real"})
    pin = pin_for(good)
    evil = tar_bytes({"tool": b"evil"})
    result = installer.install(pin, plat="linux-amd64", fetcher=lambda url: evil, directory=tmp_path)
    assert result.status == "failed" and "checksum mismatch" in result.detail
    assert list(tmp_path.iterdir()) == []
    # not even a corrupt archive is opened when the hash is wrong
    result = installer.install(pin, plat="linux-amd64", fetcher=lambda url: b"not an archive", directory=tmp_path)
    assert "checksum mismatch" in result.detail


def test_the_member_is_taken_by_name_never_by_path(tmp_path):
    archive = tar_bytes({"../../escape/tool": b"payload"})
    result = installer.install(pin_for(archive), plat="linux-amd64", fetcher=lambda url: archive, directory=tmp_path / "bin")
    assert result.status == "installed"
    assert (tmp_path / "bin" / "tool").read_bytes() == b"payload"
    assert not (tmp_path / "escape").exists()


@pytest.mark.parametrize("files", [{"other": b"x"}, {"a/tool": b"1", "b/tool": b"2"}])
def test_a_missing_or_ambiguous_member_fails(tmp_path, files):
    archive = tar_bytes(files)
    result = installer.install(pin_for(archive), plat="linux-amd64", fetcher=lambda url: archive, directory=tmp_path)
    assert result.status == "failed" and "expected 1" in result.detail and list(tmp_path.iterdir()) == []


def test_an_unpinned_entry_or_a_platform_without_a_pin_is_skipped_without_downloading(tmp_path):
    def boom(url):
        raise AssertionError("must not download")
    unpinned = lock.parse({"schema": 1, "tools": {"t": {"repo": "o/r", "archive": "zip"}}})["t"]
    assert installer.install(unpinned, fetcher=boom, directory=tmp_path).status == "skipped"
    archive = tar_bytes({"tool": b"x"})
    assert installer.install(pin_for(archive), plat="darwin-arm64", fetcher=boom, directory=tmp_path).status == "skipped"


def test_a_download_error_is_reported_not_raised(tmp_path):
    def broken(url):
        raise installer.InstallError("download failed: boom")
    result = installer.install(pin_for(tar_bytes({"tool": b"x"})), plat="linux-amd64", fetcher=broken, directory=tmp_path)
    assert result.status == "failed" and "boom" in result.detail


def test_redirects_are_only_followed_to_release_hosts():
    handler = installer._SameHostsOnly()
    req = installer.Request("https://github.com/o/r/releases/download/v1/x")
    ok = handler.redirect_request(req, None, 302, "Found", {}, "https://objects.githubusercontent.com/abc")
    assert ok is not None
    for target in ("https://evil.test/x", "http://objects.githubusercontent.com/x"):
        with pytest.raises(installer.InstallError, match="refusing a redirect"):
            handler.redirect_request(req, None, 302, "Found", {}, target)


def test_the_bin_directory_is_added_to_path_once_and_found_by_discovery(tmp_path, monkeypatch):
    monkeypatch.setenv("REDOPS_BIN_DIR", str(tmp_path))
    monkeypatch.setenv("PATH", "/usr/bin")
    installer.ensure_tool_path()
    assert os.environ["PATH"].split(os.pathsep)[0] == str(tmp_path)
    installer.ensure_tool_path()
    assert os.environ["PATH"].split(os.pathsep).count(str(tmp_path)) == 1
    tool = tmp_path / "fakebin"
    tool.write_text("#!/bin/sh\necho fakebin 1.2\n")
    tool.chmod(0o755)
    assert installer.which("fakebin") == str(tool)
    monkeypatch.setenv("PATH", "/usr/bin")
    monkeypatch.setenv("REDOPS_BIN_DIR", str(tmp_path / "nope"))
    installer.ensure_tool_path()                       # a directory that does not exist is not added
    assert str(tmp_path / "nope") not in os.environ["PATH"]


# ── commands ───────────────────────────────────────────────────────────────

@pytest.fixture()
def cli():
    from redops.main import app
    return lambda *args: CliRunner().invoke(app, list(args))


@pytest.fixture()
def fake_lock(tmp_path, monkeypatch):
    archive = tar_bytes({"tool": b"#!/bin/sh\necho tool 1.0.0\n"})
    path = tmp_path / "lock.json"
    pin = pin_for(archive, name="mytool", member="tool", binary="mytool")
    path.write_text(json.dumps({"schema": 1, "tools": {
        "mytool": {"repo": "o/r", "binary": "mytool", "archive": "tar.gz", "member": "tool", "version": "1.0.0",
                   "assets": {"linux-amd64": {"url": pin.assets["linux-amd64"].url, "sha256": pin.assets["linux-amd64"].sha256}}},
        "later": {"repo": "o/later", "archive": "zip"}}}))
    monkeypatch.setattr(lock, "LOCK_PATH", path)
    monkeypatch.setattr(lock, "current_platform", lambda: "linux-amd64")
    monkeypatch.setenv("REDOPS_BIN_DIR", str(tmp_path / "bin"))
    monkeypatch.setenv("PATH", "/usr/bin:/bin")
    monkeypatch.setattr(installer, "fetch", lambda url: archive)
    return tmp_path


def test_check_lists_missing_tools_and_exits_1(fake_lock, cli):
    out = cli("tools", "check")
    assert out.exit_code == 1
    assert "mytool" in out.output and "will install 1.0.0" in out.output
    assert "later" in out.output and "no release pinned yet" in out.output


def test_install_then_check_finds_the_tool(fake_lock, cli):
    first = cli("tools", "install")
    assert first.exit_code == 0, first.output
    assert "mytool" in first.output and "later" in first.output and "not pinned yet" in first.output
    assert (fake_lock / "bin" / "mytool").exists()
    assert "installed" in cli("tools", "check").output


def test_install_of_an_unknown_name_is_refused(fake_lock, cli):
    out = cli("tools", "install", "nope")
    assert out.exit_code == 2 and "not in the lock" in out.output


def test_install_exits_1_when_a_checksum_does_not_match(fake_lock, cli, monkeypatch):
    monkeypatch.setattr(installer, "fetch", lambda url: b"tampered")
    out = cli("tools", "install", "mytool")
    assert out.exit_code == 1 and "checksum mismatch" in out.output
    assert not (fake_lock / "bin" / "mytool").exists()


# ── the updater script ─────────────────────────────────────────────────────

@pytest.fixture()
def updater():
    spec = importlib.util.spec_from_file_location("update_tools_lock", ROOT / "scripts" / "update_tools_lock.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def release(name="t", version="2.0.0", archive="zip", tamper=False, omit=None):
    """A fake release: the downloads keyed by URL, as the updater asks for them."""
    base = f"https://github.com/o/{name}/releases/download/v{version}"
    files, lines = {}, []
    for plat in ("linux_amd64", "linux_arm64"):
        asset = f"{name}_{version}_{plat}.{archive}"
        data = f"{plat}-bytes".encode()
        sha = hashlib.sha256(data).hexdigest()
        if tamper:
            data = b"something else"
        if asset != omit:
            lines.append(f"{sha}  {asset}")
        files[f"{base}/{asset}"] = data
    files[f"{base}/{name}_{version}_checksums.txt"] = ("\n".join(lines) + "\n").encode()
    files[f"https://api.github.com/repos/o/{name}/releases/latest"] = json.dumps({"tag_name": f"v{version}"}).encode()
    return files


def get_from(files):
    def get(url):
        if url not in files:
            raise OSError(f"unexpected download {url}")
        return files[url]
    return get


def lock_with(**entries):
    return {"schema": 1, "tools": entries}


def test_the_updater_pins_a_release_with_the_projects_own_checksums(updater):
    lk = lock_with(t={"repo": "o/t", "binary": "t", "archive": "zip", "member": "t"})
    new, errors = updater.update(lk, [], {}, False, get_from(release()))
    assert errors == []
    entry = new["tools"]["t"]
    assert entry["version"] == "2.0.0" and set(entry["assets"]) == {"linux-amd64", "linux-arm64"}
    assert entry["assets"]["linux-arm64"]["sha256"] == hashlib.sha256(b"linux_arm64-bytes").hexdigest()
    assert lock.parse(new)["t"].pinned                           # and the result is a valid lock


def test_a_pinned_entry_is_only_moved_with_upgrade_or_an_explicit_version(updater):
    pinned = lock_with(t={"repo": "o/t", "archive": "zip", "version": "1.0.0", "assets": {}})
    kept, _ = updater.update(pinned, [], {}, False, get_from(release()))
    assert kept["tools"]["t"]["version"] == "1.0.0"
    moved, _ = updater.update(pinned, [], {}, True, get_from(release()))
    assert moved["tools"]["t"]["version"] == "2.0.0"
    exact, _ = updater.update(pinned, ["t"], {"t": "2.0.0"}, False, get_from(release()))
    assert exact["tools"]["t"]["version"] == "2.0.0"


def test_a_download_that_differs_from_the_published_checksum_changes_nothing(updater):
    lk = lock_with(t={"repo": "o/t", "archive": "zip"}, u={"repo": "o/u", "archive": "zip"})
    files = {**release("t", tamper=True), **release("u")}
    new, errors = updater.update(lk, [], {}, False, get_from(files))
    assert len(errors) == 1 and errors[0].startswith("t:") and "publishes" in errors[0]
    assert "version" not in new["tools"]["t"] and new["tools"]["u"]["version"] == "2.0.0"   # the other still updates


def test_an_asset_missing_from_the_checksums_file_is_an_error(updater):
    lk = lock_with(t={"repo": "o/t", "archive": "zip"})
    _, errors = updater.update(lk, [], {}, False, get_from(release(omit="t_2.0.0_linux_arm64.zip")))
    assert errors and "not in the project's checksums file" in errors[0]


def test_the_updater_main_writes_the_lock_and_returns_1_on_failure(updater, tmp_path):
    path = tmp_path / "lock.json"
    path.write_text(json.dumps(lock_with(t={"repo": "o/t", "archive": "zip"})))
    assert updater.main(["--lock", str(path)], get=get_from(release())) == 0
    assert json.loads(path.read_text())["tools"]["t"]["version"] == "2.0.0"
    path.write_text(json.dumps(lock_with(t={"repo": "o/t", "archive": "zip"})))
    assert updater.main(["--lock", str(path)], get=get_from(release(tamper=True))) == 1
    with pytest.raises(SystemExit):
        updater.main(["--lock", str(path), "ghost"], get=get_from({}))


def test_hand_pinned_tools_are_skipped_by_the_weekly_upgrade_but_still_pinnable_by_name(updater, capsys):
    lk = lock_with(amass={"repo": "o/amass", "archive": "zip", "version": "4.2.0", "assets": {}},
                   t={"repo": "o/t", "archive": "zip", "version": "1.0.0", "assets": {}})
    new, errors = updater.update(lk, [], {}, True, get_from(release()))        # --upgrade, nothing named
    assert errors == []                                                          # no download was even tried for amass
    assert new["tools"]["amass"]["version"] == "4.2.0" and new["tools"]["t"]["version"] == "2.0.0"
    assert "amass: skipped, pinned by hand" in capsys.readouterr().out
    named, errors = updater.update(lk, ["amass"], {}, True, get_from({}))        # asked for by name: it is tried
    assert errors and errors[0].startswith("amass:")


def test_the_hand_pinned_list_matches_the_lock_so_nothing_else_can_silently_break_the_weekly_run(updater):
    tools = json.loads((ROOT / "redops" / "toolchain" / "tools.lock.json").read_text())["tools"]
    assert set(updater.HAND_PINNED) <= set(tools)
    for name, entry in tools.items():
        if name in updater.HAND_PINNED:
            continue
        for plat, asset in entry["assets"].items():
            expected = f"{name}_{entry['version']}_{plat.replace('-', '_')}.{entry['archive']}"
            assert asset["url"].rsplit("/", 1)[1] == expected, (
                f"{name} does not follow the updater's asset naming; add it to HAND_PINNED in scripts/update_tools_lock.py")


def test_the_workflow_still_opens_a_pull_request_when_one_tool_fails_and_then_fails_the_job():
    wf = (ROOT / ".github" / "workflows" / "update-tools-lock.yml").read_text()
    assert "id: pin" in wf and "|| status=$?" in wf and "steps.pin.outputs.status != '0'" in wf
    assert wf.index("gh pr create") < wf.index("steps.pin.outputs.status != '0'")      # the PR comes first


def test_the_workflow_and_dockerfile_exist_and_use_the_lock():
    wf = (ROOT / ".github" / "workflows" / "update-tools-lock.yml").read_text()
    assert "scripts/update_tools_lock.py" in wf and "gh pr create" in wf and "git push --force-with-lease" in wf
    assert "gh pr merge" not in wf and "--admin" not in wf               # it opens a PR; it never merges one
    docker = (ROOT / "Dockerfile").read_text()
    assert "redops tools install" in docker and "USER redops" in docker
