"""Anonymous public SDK + guarded transfer probe, no model/Discord/corpus calls."""

import asyncio
import hashlib
from unittest.mock import patch

from app import data_sources as sources


async def main():
    with (
        patch.object(sources.catalog, "policy", return_value=1),
        patch.object(sources, "credentials", return_value=None),
    ):
        for provider, ref, file in (
            ("huggingface", "lhoestq/demo1", "data/test.csv"),
            ("kaggle", "uciml/iris", "Iris.csv"),
            ("naturalearth", "countries", ""),
        ):
            found = await sources.search(provider, "iris")
            plan = await sources.resolve(provider, ref, file)
            count, digest = 0, hashlib.sha256()
            async with sources.response(provider, plan.url) as response:
                async for chunk in response.aiter_raw():
                    count += len(chunk)
                    if count > 20 * 1024**2:
                        raise ValueError("Probe exceeds its 20 MiB cap")
                    digest.update(chunk)
            print(
                provider,
                "search_results",
                len(found),
                "revision",
                plan.revision,
                "bytes",
                count,
                "sha256",
                digest.hexdigest(),
                flush=True,
            )


if __name__ == "__main__":
    asyncio.run(main())
