"""Pass a fresh Python reference to a standalone test, outside Cargo."""
import json
import os
from pathlib import Path
import subprocess
import tempfile


def run_native_case(target, test, reference):
    root = Path(__file__).resolve().parents[1]
    tests = [test] if isinstance(test, str) else list(test)
    assert tests, "native alignment needs at least one test"
    temp_root = root / "build" / "tmp"
    temp_root.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-alignment-", dir=temp_root) as directory:
        oracle = Path(directory) / "oracle.json"
        oracle.write_text(json.dumps(reference, separators=(",", ":")), encoding="ascii")
        result = subprocess.run(
            ["cargo", "test", "--no-default-features",
             *(["--lib"] if target is None else ["--test", target]),
             "--", "--exact", *tests],
            cwd=root,
            env={**os.environ, "TPDECOMP_TEST_NATIVE_ORACLE": str(oracle)},
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=210,
        )
        assert result.returncode == 0, result.stdout
        assert f"test result: ok. {len(tests)} passed;" in result.stdout, result.stdout
