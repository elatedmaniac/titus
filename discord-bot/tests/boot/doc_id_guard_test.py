"""rag_delete and rag_read_document refuse ids that are not one path segment, before any HTTP."""

from _check import check_true, ok, summary  # noqa: E402

import asyncio
from unittest.mock import AsyncMock, patch

from app import tools


async def main():
    pass
    transport = AsyncMock()
    with patch.object(tools, "_docling", transport):
        for bad in ("..", "../x", "a/b", "", ".hidden", "a" * 129):
            for call in (tools.rag_delete(bad), tools.rag_read_document(bad)):
                out = await call
                check_true((bad, out), isinstance(out, tools.Failure) and out.outcome == "invalid")
                ok()
        transport.delete.assert_not_called()
        transport.get.assert_not_called()
        ok()


asyncio.run(main())
raise SystemExit(summary())
