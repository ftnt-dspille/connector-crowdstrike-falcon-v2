# CrowdStrike Falcon v2 for FortiSOAR

Version 1.0.21. 45 operations for alerts, hosts, cases, custom indicators, real time response, quarantine, on-demand scans, vulnerabilities, Fusion workflows and event search,
scheduled ingestion of alerts, and 30 use-case playbooks. Written from scratch on CrowdStrike's public API reference. It installs beside the
CrowdStrike Falcon connector that ships with FortiSOAR.

**Status.** Every operation is tested against a mock of the Falcon API that keeps its state. Every playbook and the ingestion ran on a
FortiSOAR against that mock, each with a working case and a refused one. On a real Falcon tenant the
searches and look-ups work, and so do creating, editing and deleting an indicator, alert tags, containing a Linux host and releasing it, and
real time response on Linux: commands, your own scripts, triage, live search and clean-up. The same on Windows and Mac, and scans, processes, cases
and quarantined files are not tested there yet;
[docs/research.md](docs/research.md) lists what is left to check.

## What it covers

- **Cases**, the API that replaced Falcon's incidents, with evidence, comments and tags.
- **Hosts by name.** Every host field takes hostnames, IP addresses or host IDs.
- **Real time response** in one step: it opens a session, sends the command with the lowest permission level that has it, reads the whole output and closes the session.
- **Scripts on many hosts at once**: your own, or the ones that come with the connector to look a host over, find a file live, and clean a host up. They are in
  [host_scripts](crowdstrike-falcon-v2/host_scripts), so you can read what runs on your hosts. Clean-up checks its target first and refuses when it does not match.
- **Containment** that can wait until it is done, and reports the state before and after.
- **Event search** with queries in CrowdStrike Query Language.
- **Clear refusals.** An error names the scope that the API client lacks.

## Set up

1. **Create an API client.** In the Falcon console, open *Support and resources*, *API clients and keys*, and choose *Create API client*. Your user
   needs the role Falcon Administrator.
2. **Tick the scopes.** To read alerts and hosts and to run the ingestion, *Alerts: Read* and *Hosts: Read* are enough.
   [docs/permissions.md](docs/permissions.md) has the scopes of every operation, [docs/use-cases.md](docs/use-cases.md) those of every playbook.
3. **Copy what the console shows next.** The secret is shown only this once.

   | In the Falcon console | Field in FortiSOAR |
   |---|---|
   | Base URL | **Cloud**. Pick the same address. For a proxy or a mock server pick *Custom URL* and fill in **Base URL** |
   | Client ID | **Client ID** |
   | Secret | **Client Secret** |

4. **Member CID** stays empty, unless your account is the parent in Falcon Flight Control and this configuration is for one child: enter the CID of the child.
5. **Verify SSL** stays on. Clear it only for a mock server you know.
6. Save. The health check signs in and reads one alert or host. FortiSOAR must reach the Base URL on port 443. If the API client has an IP allowlist, add
   the address FortiSOAR goes out with.
7. **Real time response** also needs the setting *Real Time Response* in the response policy of the host, and *Custom Scripts* for scripts.

## Ingest alerts

Open the connector and choose *Configure CrowdStrike Falcon Alert Ingestion*. Choose the severity, check the preview and set a schedule. Each Falcon alert
becomes one FortiSOAR alert, found again by its composite ID.

- **The description tells the story**: how serious, whether the sensor blocked it, who and where, the process tree with command lines, connections, names
  looked up, files written, CrowdStrike's priority with its reasons, and a link to the alert in Falcon.
- **The fields are filled for search, correlation and playbooks**: type, kill chain phase, technique, host, user, domain, device, source and destination,
  file, hash, process, parent process, process tree and the decoded PowerShell command.
- **Changes in Falcon arrive too.** A later run updates the alert, for example with a new status or owner in Falcon. It never changes the severity, type,
  kill chain phase and status that an analyst or another playbook has set here.
- **Alerts of other products** that CrowdStrike collects, such as FortiNDR, come in with the address of the device, even when it has no sensor.
- An alert that is closed in Falcon starts as closed. A run that finds more alerts than *Maximum Records Per Run* fails and says so, instead of leaving some out.

The link is in the description only, written so that FortiSOAR does not take the customer ID in it for an indicator.

## Use cases

Open an alert in FortiSOAR and run a playbook from its *Execute* menu. It takes the host, file or alert from the open alert, asks you before it changes
something in Falcon, and writes its result on the alert as a comment.

| You want to | Playbook |
|---|---|
| know how bad an alert is and what to do next | Investigate: Look into an Alert |
| follow up an alert of another product, such as FortiNDR, that names only an address | Investigate: Look into an Alert |
| get rid of a harmless finding that keeps firing | Triage: Close Repeats of a False Alarm |
| take a host off the network, and give it back when it is clean | Contain: Isolate a Host, then Recover |
| check a list of indicators from a threat report on all hosts | Hunt: Look for Indicators on All Hosts |
| know what to patch first | Prioritise: Vulnerabilities to Fix First |
| close an alert in FortiSOAR and Falcon together | Close: End an Alert on Both Sides |

### Let them run by themselves

Four playbooks do the same work without a click. They are switched off when the connector is installed. Clone the collection, open the playbook and make it active.

| Playbook | What it does |
|---|---|
| Automatic: Investigate New Alerts | writes the findings and the next step on each new alert of medium severity and above |
| Automatic: Ask to Isolate on a Serious Alert | asks a person when an alert is critical, or high and not blocked |
| Automatic: Close a Known False Alarm | closes an alert when an analyst closed the same finding from the same source as a false alarm in the last 30 days |
| Automatic: Close in Falcon What Is Closed Here | closes the alert in Falcon with the same reason and notes |

*Close: Follow What Was Closed in Falcon* does the reverse. Put it on a schedule, for example every hour.

[docs/use-cases.md](docs/use-cases.md) has all 21, with the scopes each one needs.

## Example: isolate a host

Run the sample playbook *Contain: Isolate a Host* and enter `wks-0142`. It shows who used the host last and asks. After a yes it contains the host, waits, and
writes for example: "wks-0142 now has the status contained. Reason: malware confirmed". In a playbook of your own, use the operation Contain Hosts with

```yaml
hosts: wks-0142, 192.0.2.21
wait_seconds: 60
```

`vars.steps.<step>.data.finished` is false when a host is offline. Falcon contains it when it is back.

## Good to know

- **Hosts by name.** When a name or address fits more than one host, the operation stops and lists the IDs. It never picks one.
- **Dates** take a date, epoch seconds, or a period such as `24h` or `7d`.
- **More Conditions (FQL)** adds to the other fields. A filter with `,` (or) is put in brackets for you.
- **Blocking** works for hashes only. CrowdStrike can detect domains and addresses, not block them.
- **Files from hosts** arrive as a 7z archive with the password `infected`.
- **Limits.** After "too many requests" the connector waits as long as CrowdStrike asks, up to a minute, and tries again.

## Trouble

| What you see | Why |
|---|---|
| "CrowdStrike refused the sign-in" | wrong ID or secret, or the cloud is not the one in *Base URL* |
| "The API client lacks a scope: ..." | edit the API client and tick that scope. A new token is needed: wait half an hour, or save the configuration with a new secret |
| "The host is offline" | turn on *Queue if Offline* and read the output later with Get Command Result |
| "... or more hosts have the name" | use one of the IDs in the message |

## Build and test

```bash
python3 scripts/build_info.py        # info.json and docs/permissions.md
python scripts/build_playbooks.py    # playbooks.json, in a Python that has fsr-playbooks
python scripts/build_use_cases.py    # docs/use-cases.md
MOCKPACK_CROWDSTRIKE_PACK=<mockpack>/packs/crowdstrike-falcon pytest
```

`FALCON_SCHEMAS=scripts/output_schemas.json` in front of pytest writes the output schemas again.
