import asyncio


async def run(path, loop):
    # ruleid: asyncio-shell
    await asyncio.create_subprocess_shell("ls " + path)
    # ruleid: asyncio-shell
    await asyncio.create_subprocess_shell("ls")
    # ruleid: asyncio-shell
    await loop.subprocess_shell(Proto, "ls")
    # ok: asyncio-shell
    await asyncio.create_subprocess_exec("ls", "--", path)
