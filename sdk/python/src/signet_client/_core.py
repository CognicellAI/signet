"""Bounded subprocess calls into Signet's reference CLI."""

import asyncio


async def invoke_core(binary, directory, command, *options, data=b""):
    process = await asyncio.create_subprocess_exec(
        binary,
        "--dir",
        str(directory),
        command,
        *options,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        output, _ = await asyncio.wait_for(process.communicate(data), 20)
    finally:
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            await process.wait()
    if process.returncode:
        raise ValueError(f"signet-core {command} failed")
    return output
