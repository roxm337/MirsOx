#!/usr/bin/env python3
"""Check the signature of a release archive the same way as ./mirsox update."""

import sys
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

if __name__ == "__main__":
    archive, version = Path(sys.argv[1]).resolve(), sys.argv[2]
    loader = SourceFileLoader("mirsox", str(ROOT / "mirsox"))
    mirsox = module_from_spec(spec_from_loader("mirsox", loader))
    loader.exec_module(mirsox)
    signature = archive.with_name(archive.name + ".sigstore.json")
    try:
        mirsox.verify_signature(archive, signature, version)
        mirsox.unpack(archive, version)
    except mirsox.Problem as problem:
        sys.exit(str(problem))
