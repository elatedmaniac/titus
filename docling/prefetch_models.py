"""Download every model the service needs, at image build time."""

import os
from pathlib import Path

EMBEDDING_MODEL = os.environ["INGEST_EMBEDDING_MODEL"]


def main() -> None:
    print("→ docling layout / tableformer / rapidocr", flush=True)
    from docling.utils.model_downloader import download_models

    download_models(
        output_dir=Path(os.environ["DOCLING_ARTIFACTS_PATH"]),
        progress=False,
        with_layout=True,
        with_tableformer=True,
        # Opt-in OCR for scanned PDFs. RapidOCR is the ONNX engine, so it costs
        # ~80 MB rather than EasyOCR's torch-backed ~500 MB.
        with_rapidocr=True,
        # Enrichment models we do not enable: formula/code understanding and picture
        # classification each add several hundred MB and a per-element inference pass.
        with_code_formula=False,
        with_picture_classifier=False,
    )

    print(f"→ fastembed {EMBEDDING_MODEL}", flush=True)
    from fastembed import TextEmbedding

    TextEmbedding(model_name=EMBEDDING_MODEL)

    print(f"→ tokenizer {EMBEDDING_MODEL}", flush=True)
    from transformers import AutoTokenizer

    AutoTokenizer.from_pretrained(EMBEDDING_MODEL)

    print("✓ all models cached", flush=True)


if __name__ == "__main__":
    main()
