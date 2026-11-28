"""Validate configuration and start the Discord bot."""

import logging
import sys


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)-7s %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    try:
        from .bot import bot
        from .config import settings
    except Exception as exc:  # noqa: BLE001
        print(f"startup failed: {exc.__class__.__name__}: {exc}", file=sys.stderr)
        return 1

    try:
        from collections import Counter

        from . import principals

        roster = principals.roster()
    except Exception as exc:  # noqa: BLE001
        print(f"startup failed: PRINCIPALS is unusable: {exc}", file=sys.stderr)
        return 1
    census = Counter(roster.values())
    logging.getLogger("discord-bot").info(
        "roster: %d principal(s) %s", len(roster), dict(sorted(census.items()))
    )

    try:
        from . import selfcheck
        from . import selftest  # type: ignore[attr-defined]  # copied in at image build from shared/selftest.py

        selfcheck.run()
        selftest.write_status(selftest.STATUS_FILE, selfcheck.suites())
    except Exception as exc:  # noqa: BLE001
        print(f"startup failed: {exc}", file=sys.stderr)
        return 1

    import httpx

    try:
        if settings.inference_oauth:
            import asyncio
            from . import inference_auth

            async def probe():
                async with inference_auth.client() as client:
                    return await client.get(f"{settings.model_base_url.rstrip('/')}/models")

            r = asyncio.run(probe())
        else:
            from beepboop_security import project_tls

            r = httpx.get(
                f"{settings.model_base_url.rstrip('/')}/models",
                headers={"Authorization": f"Bearer {settings.model_api_key}"},
                timeout=10,
                verify=project_tls.verify(settings.model_base_url),
            )
        ids = [m.get("id") for m in r.json().get("data", [])] if r.status_code == 200 else []
        if settings.model in ids:
            logging.info("model endpoint ok: %s serves %s", settings.model_base_url, settings.model)
        else:
            logging.warning(
                "model endpoint %s answered %s but does not list %s (has: %s)",
                settings.model_base_url,
                r.status_code,
                settings.model,
                ids[:4],
            )
    except Exception as exc:  # noqa: BLE001
        logging.warning(
            "model endpoint %s UNREACHABLE at boot (%s) — inference will fail "
            "until it is; identity commands still work",
            settings.model_base_url,
            exc.__class__.__name__,
        )

    bot.run(settings.bot_token, log_handler=None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
