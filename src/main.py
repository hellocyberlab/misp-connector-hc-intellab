"""HC IntelLab to MISP connector.

Every `CONNECTOR_DURATION_PERIOD`, reads the team's entities from an HC IntelLab
Data API and writes them to MISP as events. `python main.py --once` runs one
sync and exits, for cron or a first test.
"""

from __future__ import annotations

import argparse
import logging
import signal
import sys
import threading

from connector.misp_writer import EventDefaults, MispWriter, PyMispApi
from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connector.sync import Sync
from hc_intellab_client import DataApiError, HcIntellabClient

logger = logging.getLogger("hc-intellab-misp")

RETRY_CONNECT_SECONDS = 60


def build(settings: ConnectorSettings) -> Sync:
    client = HcIntellabClient(
        api_url=str(settings.hc_intellab.api_url),
        export_key=settings.hc_intellab.export_key.get_secret_value(),
    )
    misp = settings.misp
    api = PyMispApi(str(misp.url), misp.key.get_secret_value(), verify_ssl=misp.verify_ssl)
    writer = MispWriter(
        api,
        EventDefaults(
            distribution=misp.distribution,
            sharing_group_id=misp.sharing_group_id,
            threat_level_id=misp.threat_level_id,
            analysis=misp.analysis,
            publish=misp.publish,
        ),
    )
    return Sync(settings, client, writer)


def run_once(sync: Sync, settings: ConnectorSettings) -> bool:
    path = settings.connector.state_file
    state = ConnectorState.load(path)
    try:
        result = sync.run(state)
    except DataApiError as error:
        logger.error("%s", error)
        return False
    except Exception:
        logger.exception("Sync failed; it will run again next time")
        return False
    state.save(path)
    return not result.failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--once", action="store_true", help="run one sync and exit")
    args = parser.parse_args()

    settings = ConnectorSettings.load()
    logging.basicConfig(
        level=settings.connector.log_level.upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    stop = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())

    # PyMISP connects when it is created: wait for MISP instead of crashing
    while True:
        try:
            sync = build(settings)
            break
        except Exception as error:  # noqa: BLE001
            logger.error("Cannot connect to MISP: %s", error)
            if args.once or stop.wait(RETRY_CONNECT_SECONDS):
                return 1

    if args.once:
        return 0 if run_once(sync, settings) else 1

    period = settings.connector.duration_period.total_seconds()
    logger.info("Connector started; syncing every %s", settings.connector.duration_period)
    while not stop.is_set():
        run_once(sync, settings)
        stop.wait(period)
    logger.info("Connector stopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
