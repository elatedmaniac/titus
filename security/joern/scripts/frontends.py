"""Explicit language selection; a capture uses exactly one Joern frontend."""

FRONTENDS = {
    "python": {"joern": "pythonsrc", "suffixes": {".py"}, "source_ast": "python_ast"},
    "rust": {"joern": "rust", "suffixes": {".rs"}, "source_ast": "joern_only"},
    "javascript": {
        "joern": "jssrc",
        "suffixes": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"},
        "source_ast": "joern_only",
    },
}


def select_language(paths, requested="auto"):
    from pathlib import Path

    requested = "javascript" if requested == "typescript" else requested
    families = {
        name
        for path in paths
        for name, spec in FRONTENDS.items()
        if Path(path).suffix.lower() in spec["suffixes"]
    }
    unsupported = [
        p
        for p in paths
        if not any(Path(p).suffix.lower() in spec["suffixes"] for spec in FRONTENDS.values())
    ]
    if unsupported or len(families) != 1:
        raise ValueError(
            "Source files must belong to one supported language family; split mixed packages into captures"
        )
    detected = next(iter(families))
    if requested not in ("auto", detected):
        raise ValueError(f"Requested frontend {requested} does not match {detected} source")
    return detected
