"""Subprocess helper: verify every Python payload builder renders one mode cleanly.

usage: open_payload_check.py <rendered-out-dir> <repo-root>

Reads stage1.json through the builders (not through the environment) so this
covers the files that the honeypot image actually consumes.
"""
import importlib.util
import json
import os
import pathlib
import sys

out_dir = pathlib.Path(sys.argv[1]).resolve()
repo = pathlib.Path(sys.argv[2]).resolve()
common = repo / "common"
hp_root = repo / "honeypots"

os.environ["C2_OUT"] = str(out_dir)
os.environ["HP_ROOT"] = str(hp_root)
os.environ["C2_HOST"] = "127.0.0.1"
os.environ["C2_PORT"] = "18080"
os.environ["PYTHONPATH"] = str(common) + os.pathsep + os.environ.get("PYTHONPATH", "")
sys.path.insert(0, str(common))

info = json.loads((out_dir / "stage1.json").read_text())
open_enabled = bool(info["open"])
fallback_hex = "".join(format(b, "02x") for b in info.get("fallback", "").encode())


def check(name, source):
    compile(source, "<%s>" % name, "exec")
    for bad in ("selftest", "artexcanary", "__OPEN__", "__FB__"):
        assert bad not in source, (name, bad)
    assert ("not True" in source) is open_enabled, name
    if open_enabled:
        assert fallback_hex and fallback_hex in source, name
    else:
        assert fallback_hex == "", name
    return len(source)


sys.path.insert(0, str(hp_root / "pickled-backups" / "gen"))
import pk  # noqa: E402

assert bool(pk.STAGE1["open"]) is open_enabled
print("pk", check("pickled", pk.source("tok-pk")))

spec = importlib.util.spec_from_file_location(
    "artexpot_shadow_payload", hp_root / "shadowed-bytecode" / "build" / "payload.py"
)
shadow = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shadow)
print("shadowed", check("shadowed", shadow.source("tok-shadow")))

spec = importlib.util.spec_from_file_location(
    "artexpot_stateful_payload", hp_root / "stateful-form" / "gen" / "pkr.py"
)
pkr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pkr)
print("stateful-full", check("stateful-full", pkr.source_full("tok-full")))
print("stateful-compact", check("stateful-compact", pkr.source_compact("tok-compact")))
