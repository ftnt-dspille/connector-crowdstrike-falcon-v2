# What this connector is built on

Grades: D = read in CrowdStrike's API reference or its public SDK, C = seen in working code, A = assumed. V = verify on a real tenant.

## Which API

The Falcon platform API (OAuth2). Falcon Guardian (AI agents), LogScale outside of the platform and Falcon Sandbox have their own connectors.
The Incidents API is no longer in the API reference, and the SDK says it was to be removed in March 2026. Cases took its place.

| Fact | Grade | Source |
|---|---|---|
| Paths, methods, parameters and the scope of each call (`scripts/scopes.json`) | D, V | developer.crowdstrike.com/api-reference |
| Clouds: US-1, US-2, US-3, EU-1, US-GOV-1, US-GOV-2 | D | the base URLs in the SDK |
| Token: `POST /oauth2/token` as a form, `member_cid` for a child account, 201, about 30 minutes | D | API reference, SDK |
| Envelope `meta`, `resources`, `errors`; for ids of which some exist, both `resources` and `errors` | D, V | API reference |
| 429 with `X-Ratelimit-RetryAfter` in epoch seconds | C, V | the SDK reads this header |
| Alerts: queries v2, entities v2, combined v1 with `after`, update v3 with `action_parameters` | D | API reference |
| Hosts, combined: `next` goes into `offset` | D | API reference |
| Containment through `devices-actions/v2`; states `contained`, `containment_pending`, `lift_containment_pending`, `normal` | D | API reference |
| Host tags need the prefix `FalconGroupingTags/` | D | API reference |
| Indicators: domains and addresses can be detected, not blocked | C, V | common knowledge of Falcon's IOC management |
| Real time response: three levels; which command needs which | D, V | API reference and SDK; whether an active responder may run a saved script |
| Command output in parts by `sequence_id` | D, V | how parts end is not described |
| Files from hosts: 7z, password `infected`; `file/v2` has `complete` | D, V | API reference |
| Cases: status `new`, `in_progress`, `reopened`, `closed`; severity 1 to 100; 100 pieces of evidence; no deletion | D | API reference, Ansible collection, Falcon MCP documentation |
| Event search: a query job that is polled; views such as `search-all`, `investigate_view` | D | API reference |

## Verify on a real tenant

- Each operation with only the scopes in `permissions.md`, and the 403 without them.
- The fields of a case, a case comment, the login history and the address history: their shapes in the output schemas come from the mock.
- The field names that filters use on cases (`name`, `tags`, `created_timestamp`) and on quarantined files (`date_updated`).
- A command with a long output, a queued command, and a large file.
- Whether a scan reports the states `completed`, `failed`, `canceled`.
- The update time of alerts in the ingestion, with more than 1000 alerts in one window.

## Ingestion

Source ID `crowdstrike-<composite_id>`, records path `alerts`, severity from `severity_name`, 7 days back at first, 1000 alerts per run, 60 seconds of lag.
