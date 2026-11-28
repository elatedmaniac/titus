"""The two classifiers, loaded once, scored over bounded text.

toxic      ToxicLanguage (Detoxify unbiased-small): per sentence; flagged labels are
           toxicity, severe_toxicity, obscene, threat, insult, identity_attack,
           sexual_explicit above `TOXIC_THRESHOLD`. identity_attack is the racism/bias
           signal and is reported on its own.
injection  protectai/deberta-v3-base-prompt-injection-v2 (Apache-2.0; not a hub validator):
           direct and indirect injection; the classifier truncates at 512 tokens, so
           text is scored in overlapping windows and the worst window wins. Known false positives: API docs, articles about
           prompt injection.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

import torch

# Every window of the text is scored up to MAX_CHARS; anything longer comes back
# `truncated`, which the client treats as not verified.
MAX_CHARS = 200_000
WINDOW, OVERLAP = 1_500, 200
MAX_WINDOWS = -(-MAX_CHARS // (WINDOW - OVERLAP))
MAX_SENTENCES = 400
TOXIC_THRESHOLD = float(os.environ.get("GUARDS_TOXIC_THRESHOLD", "0.5"))
INJECTION_THRESHOLD = float(os.environ.get("GUARDS_INJECTION_THRESHOLD", "0.95"))
INJECTION_MODEL = "protectai/deberta-v3-base-prompt-injection-v2"
INJECTION_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"

torch.set_num_threads(int(os.environ.get("GUARDS_THREADS", "4")))

_lock = threading.Lock()  # one inference at a time: the models are CPU bound
_toxic: Any = None
_injection: Any = None


def load() -> None:
    global _toxic, _injection
    from transformers import pipeline
    import nltk

    from gr_toxic_language import ToxicLanguage

    for res in ("tokenizers/punkt_tab", "tokenizers/punkt"):
        try:
            nltk.data.find(res)
        except LookupError:
            nltk.download(res.split("/")[1], quiet=True)
    _toxic = ToxicLanguage(
        threshold=TOXIC_THRESHOLD, validation_method="sentence", on_fail="noop", use_local=True
    )
    _injection = pipeline(
        "text-classification",
        INJECTION_MODEL,
        revision=INJECTION_REVISION,
        truncation=True,
        max_length=512,
        device="cpu",
    )


def windows(text: str) -> list[str]:
    step = WINDOW - OVERLAP
    out = [text[i : i + WINDOW] for i in range(0, max(len(text) - OVERLAP, 1), step)]
    assert len(out) <= MAX_WINDOWS + 1, "MAX_CHARS bounds the windows"
    return out or [text]


def toxic(text: str) -> dict[str, Any]:
    import nltk

    sentences = [s for s in nltk.sent_tokenize(text) if s.strip()][:MAX_SENTENCES]
    if not sentences:
        return {"flagged": False, "labels": {}, "sentences": 0}
    raw = _toxic._model.predict(sentences)  # {label: [score per sentence]}
    # Detoxify returns bare floats, not lists, for a one-item batch.
    scores = {k: v if isinstance(v, list) else [v] for k, v in raw.items()}
    labels: dict[str, float] = {}
    flagged = 0
    for i in range(len(sentences)):
        hit = False
        for label in _toxic._labels:
            s = float(scores[label][i])
            if s > TOXIC_THRESHOLD:
                hit = True
                labels[label] = round(max(labels.get(label, 0.0), s), 3)
        flagged += hit
    return {"flagged": bool(flagged), "labels": labels, "sentences": flagged}


def injection(text: str) -> dict[str, Any]:
    parts = windows(text)
    worst, idx = 0.0, 0
    for i, r in enumerate(_injection(parts, batch_size=8)):
        s = float(r["score"]) if r["label"] == "INJECTION" else 1.0 - float(r["score"])
        if s > worst:
            worst, idx = s, i
    return {
        "flagged": worst > INJECTION_THRESHOLD,
        "score": round(worst, 3),
        "detector": "protectai",
        "window": idx,
        "windows": len(parts),
    }


CHECKS = {"toxic": toxic, "injection": injection}


def run(text: str, checks: list[str]) -> dict[str, Any]:
    started = time.monotonic()
    truncated = len(text) > MAX_CHARS
    text = text[:MAX_CHARS]
    out: dict[str, Any] = {"truncated": truncated}
    with _lock:
        for name in checks:
            out[name] = CHECKS[name](text)
    out["ms"] = int((time.monotonic() - started) * 1000)
    return out
