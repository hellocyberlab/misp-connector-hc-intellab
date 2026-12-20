# MISP HC IntelLab Connector

Brings your team's threat intelligence from [HC IntelLab](https://hellocyberlab.io/?utm_source=misp&utm_medium=connector&utm_campaign=hc-intellab-connector) into MISP, and keeps it up to date.

## Introduction

HC IntelLab is where analysts capture intel from web pages and reports, and link threat actors, malware and observables to their evidence. This connector reads an HC IntelLab **Data API** (STIX 2.1 format) and writes **one MISP event per entity**:

| HC IntelLab | MISP |
|---|---|
| Entity (adversary, malware, tool, identity, asset, other) | Event: info is the entity's name, date is when it was created |
| IPs, domains, URLs, emails | Attributes `ip-dst`, `domain`, `url`, `email-src`, with the IDS flag |
| File hashes | Attributes `md5`, `sha1`, `sha256`, `sha512`, with the IDS flag |
| Phone numbers, other values | Attributes `phone-number`, `text` |
| Entity type, collection | Tags `hc-intellab:entity-type="…"`, `hc-intellab:collection="…"` |
| Linked ATT&CK groups, software, techniques (and techniques tagged on notes) | MITRE galaxy tags, e.g. `misp-galaxy:mitre-intrusion-set="APT28 - G0007"`, which MISP shows as its ATT&CK clusters |
| Description, analyst notes and highlights with their sources, related entities | An event report (Markdown), with links to the related entities' events |
| | `tlp:amber` (configurable) and your own tags on every event |

Which entities and fields are shared is set on the Data API in HC IntelLab.

## Requirements

- MISP 2.4.170 or later (event reports and galaxy tags), or MISP 2.5.
- A MISP user with an auth key that can create events and tags (the *User* role with tagging, or *Org Admin*).
- The MITRE ATT&CK galaxies loaded in MISP (**Galaxies → Update Galaxies**), so the ATT&CK tags show as clusters. Without them, they stay plain tags.
- An HC IntelLab plan with the Data API (Enterprise or On-Prem), and a Data API with its format set to **STIX 2.1**. In HC IntelLab, open **Data API**, create one, choose the entities and fields to share, and copy its URL and auth code.

## How it works

1. **First run:** reads every entity the Data API returns, page by page, and creates an event for each.
2. **Later runs** (every `CONNECTOR_DURATION_PERIOD`): read only the entities changed since the last sync. An event whose content would be the same as last time is not touched.
3. **Full sync:** every `HC_INTELLAB_FULL_SYNC_PERIOD`, every event is checked again. An event deleted or changed by hand in MISP is put back.
4. **Updates write only the differences.** New values are added. The connector deletes only the attributes it created, and removes only the tags it added. What analysts add in MISP stays.
5. **Deletions:** entities deleted in HC IntelLab are reported by the Data API. Depending on `HC_INTELLAB_DELETIONS` the connector:
   - `ignore` (default): keeps the event.
   - `tag`: tags it `hc-intellab:deleted` and unpublishes it.
   - `delete`: deletes it.

   Before a full sync, the connector asks for the deletions since the last sync, so a full sync misses none.
6. **Idempotent:** event and attribute UUIDs are derived from HC IntelLab's STIX ids, which stay the same in every export. Running a sync twice never creates duplicates. An event MISP refuses is logged and retried on the next run, and does not stop the others.

The sync checkpoint is a small JSON file (`CONNECTOR_STATE_FILE`, default `/data/state.json`). Delete it to start over with a full sync.

## Configuration

Set environment variables, or put the same options in `config.yml` (see `config.yml.sample`; its path can be set with `CONFIG_FILE`). Environment variables win.

| Variable | Required | Default | Description |
|---|---|---|---|
| `HC_INTELLAB_API_URL` | Yes | | The Data API URL shown in HC IntelLab, e.g. `https://kong.hellocyberlab.io/v1/data-api/<api-id>` |
| `HC_INTELLAB_EXPORT_KEY` | Yes | | The Data API's auth code |
| `HC_INTELLAB_PAGE_SIZE` | | `100` | Entities read per request, 1 to 500 |
| `HC_INTELLAB_FULL_SYNC_PERIOD` | | `P7D` | How often to check every event again (ISO 8601 duration) |
| `HC_INTELLAB_DELETIONS` | | `ignore` | `ignore`, `tag` or `delete` |
| `MISP_URL` | Yes | | Your MISP, e.g. `https://misp.example.org` |
| `MISP_KEY` | Yes | | The MISP user's auth key |
| `MISP_VERIFY_SSL` | | `true` | Check MISP's TLS certificate |
| `MISP_DISTRIBUTION` | | `0` | `0` your organisation only, `1` this community, `2` connected communities, `3` all communities, `4` a sharing group |
| `MISP_SHARING_GROUP_ID` | | | Sharing group, with distribution `4` |
| `MISP_THREAT_LEVEL_ID` | | `4` | `1` high, `2` medium, `3` low, `4` undefined |
| `MISP_ANALYSIS` | | `1` | `0` initial, `1` ongoing, `2` completed |
| `MISP_PUBLISH` | | `false` | Publish events after each change (this sends MISP's alerts and syncs to connected instances, as configured) |
| `MISP_TO_IDS` | | `true` | IDS flag on network and file indicators |
| `MISP_TLP_LEVEL` | | `amber` | TLP tag on every event: `clear`, `green`, `amber`, `amber+strict`, `red` |
| `MISP_EXTRA_TAGS` | | | More tags for every event, comma separated |
| `MISP_EVENT_INFO_PREFIX` | | | Text before each event's title, e.g. `HC IntelLab: ` |
| `CONNECTOR_DURATION_PERIOD` | | `PT1H` | Time between two syncs (ISO 8601 duration) |
| `CONNECTOR_STATE_FILE` | | `/data/state.json` | Where the sync checkpoint is kept |
| `CONNECTOR_LOG_LEVEL` | | `info` | `debug`, `info`, `warning`, `error` |

Events are created with distribution `0` (your organisation only) and unpublished by default, so nothing leaves your MISP until you decide.

## Deployment

### Docker

Set the variables, then:

```shell
docker compose up -d
```

To build the image yourself:

```shell
docker build . -t misp-connector-hc-intellab:latest
```

### Manual

```shell
cd src
pip3 install -r requirements.txt
cp ../config.yml.sample ../config.yml   # then fill it in, and set state_file to a writable path
python3 main.py --once                  # one sync, to check the setup
python3 main.py                         # keep syncing every duration_period
```

`--once` also suits a cron job instead of the built-in loop.

## Debugging

Set `CONNECTOR_LOG_LEVEL=debug`. Common errors:

- **"This Data API doesn't return STIX":** set the Data API's format to STIX 2.1 in HC IntelLab.
- **"HC IntelLab refused the request (401)":** wrong auth code, or the Data API was disabled or deleted.
- **"… (403)":** the team's plan no longer includes the Data API.
- **"MISP refused the event of …":** check that the MISP user can create events and tags. If only galaxy tags fail, the user may not be allowed to create tags: create them by updating the galaxies, or give the user the tagger permission.
- **Self-signed MISP certificate:** `MISP_VERIFY_SSL=false`, or better, add your CA to the image.

## Development

```shell
python -m venv venv && . venv/bin/activate
pip install -r tests/test-requirements.txt
python -m pytest tests
```

`tests/fixtures/data-api-page.json` is a Data API page made by HC IntelLab's own STIX builder.

---

Maintained by [HC IntelLab](https://hellocyberlab.io/?utm_source=misp&utm_medium=connector&utm_campaign=hc-intellab-connector).
