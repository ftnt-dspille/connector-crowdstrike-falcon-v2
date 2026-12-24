# Use cases

The connector ships the collection "Sample - CrowdStrike Falcon v2". Each playbook does one job end to end and writes a plain-language `summary`. Playbooks that
cut off, block, release or delete something ask a person first; a no ends the playbook without a change. Clone a playbook before you change it.

The scopes are the smallest set for that playbook, from the scope CrowdStrike documents for each call. They are not verified one by one on a real tenant yet.

## Investigate: Look into an Alert

Problem: an alert says what fired, not how far it went. Reads the alert, its host, who signed in, where else the file was seen, its processes there, the events around it and the open critical vulnerabilities of the host. Changes nothing. An unknown alert ends with a summary that says so.

- **Chains:** Get Alerts, Get Host, Get Host History, Find Hosts by Indicator, Get Processes, Search Events, Search Vulnerabilities
- **Read scopes:** Alerts: READ, Hosts: READ, IOC Management: READ, IOCs (Indicators of Compromise): READ, NGSIEM: READ, Vulnerabilities: READ
- **Write scopes:** NGSIEM: WRITE
- **Asks a person:** no

## Contain: Isolate a Host

Problem: a compromised host must leave the network now, but not by accident. Shows a person which host it is, contains it after a yes, waits, and reads the status back. A host that is unknown or contained already, and a no, end without a change.

- **Chains:** Get Host, Contain Hosts
- **Read scopes:** Hosts: READ
- **Write scopes:** Hosts: WRITE
- **Asks a person:** yes

## Recover: Scan a Host and Give Its Network Back

Problem: a contained host should come back only when it is clean. Scans the paths you name, and lifts the containment only when the scan finished, looked at files, found none malicious, and a person agrees. Otherwise the host stays contained and the summary says why.

- **Chains:** Get Host, Start Scan, Get Scan, Lift Containment
- **Read scopes:** Hosts: READ, On-demand scans (ODS): READ
- **Write scopes:** Hosts: WRITE, On-demand scans (ODS): WRITE
- **Asks a person:** yes

## Block: Stop a File on All Hosts

Problem: a malicious file should not run anywhere. Shows a person where the file was seen, then blocks its hash everywhere: it changes the indicator if there is one, and creates it if not. Then it reads the indicator back.

- **Chains:** Find Hosts by Indicator, Search Indicators, Update Indicators, Create Indicators
- **Read scopes:** Hosts: READ, IOC Management: READ
- **Write scopes:** IOC Management: WRITE
- **Asks a person:** yes

## Unblock: Remove an Indicator

Problem: an indicator hits something harmless. Shows a person the indicator, deletes it after a yes and checks that it is gone.

- **Chains:** Search Indicators, Delete Indicators
- **Read scopes:** IOC Management: READ
- **Write scopes:** IOC Management: WRITE
- **Asks a person:** yes

## Collect: Evidence from a Host

Problem: evidence disappears when a host is switched off or rebuilt. Lists the running processes and network connections, copies one file into FortiSOAR as an attachment, and closes the session. The processes are saved even if the file is not there.

- **Chains:** Run Command on Host, Close Session, Get File from Host
- **Read scopes:** Hosts: READ, Real time response: READ
- **Write scopes:** Real time response: WRITE
- **Asks a person:** no

## Collect: Run a Saved Script, Even if the Host Is Offline

Problem: the host with the evidence is not always online. Checks that the script exists in Falcon, asks a person, and runs it. For an offline host the command waits in Falcon until the host is back; the summary has what Get Command Result needs.

- **Chains:** List Response Scripts and Files, Run Command on Host, Get Command Result
- **Read scopes:** Hosts: READ, Real time response: READ
- **Write scopes:** Real time response (admin): WRITE, Real time response: WRITE
- **Asks a person:** yes

## Escalate: Open a Case for a Host

Problem: several alerts of a host belong together. Finds the open alerts of the host, opens a case with them as evidence, gives it to an analyst, sets the alerts to In Progress and reads the case back. A host without open alerts, or an unknown analyst, ends without a case.

- **Chains:** Search Alerts, List Users, Create Case, Update Alerts, Get Case
- **Read scopes:** Alerts: READ, Cases: READ, User management: READ
- **Write scopes:** Alerts: WRITE, Cases: WRITE
- **Asks a person:** no

## Close: Finish a Case and Its Alerts

Problem: a case is closed while its alerts stay open, or the other way round. Closes the alerts of the case and then the case, with the outcome as a comment on both, and checks that the case is among the closed ones.

- **Chains:** Get Case, Update Alerts, Update Case, Search Cases
- **Read scopes:** Cases: READ
- **Write scopes:** Alerts: WRITE, Cases: WRITE
- **Asks a person:** no

## Release: Give Back a Quarantined File

Problem: Falcon quarantined a file that people need. Shows a person the file, allows its hash, so that it is not taken again, releases it everywhere and reads the state back.

- **Chains:** Search Quarantined Files, Search Indicators, Update Indicators, Create Indicators, Update Quarantined Files
- **Read scopes:** IOC Management: READ, Quarantined Files: READ
- **Write scopes:** IOC Management: WRITE, Quarantined Files: WRITE
- **Asks a person:** yes

## Watch: Put a Host under Closer Watch

Problem: a host that was attacked once should get stricter policies for a while. Puts it into the static host group that has those policies, tags it, and reads both back.

- **Chains:** Get Host, List Host Groups, Update Host Group, Update Host Tags
- **Read scopes:** Host groups: READ, Hosts: READ
- **Write scopes:** Host groups: WRITE, Hosts: WRITE
- **Asks a person:** no

## Report: State of Falcon

Problem: the morning round through the Falcon console takes time. Counts new high alerts, open cases, contained hosts, hosts silent for a week and vulnerabilities that are being exploited. Changes nothing.

- **Chains:** Search Alerts, Search Cases, Search Hosts, Search Vulnerabilities, Call Any Falcon API
- **Read scopes:** Alerts: READ, Cases: READ, Hosts: READ, Vulnerabilities: READ
- **Write scopes:** none
- **Asks a person:** no

## Data Ingestion

Creates a FortiSOAR alert for each new Falcon alert, on a schedule. Open the connector and choose *Configure CrowdStrike Falcon Alert Ingestion*.

- **Chains:** Fetch Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** none
- **Asks a person:** no

## Which use case uses which operation

| Operation | Used by |
|---|---|
| Search Alerts | Escalate: Open a Case for a Host<br>Report: State of Falcon |
| Get Alerts | Investigate: Look into an Alert |
| Update Alerts | Escalate: Open a Case for a Host<br>Close: Finish a Case and Its Alerts |
| Fetch Alerts | Data Ingestion |
| Search Hosts | Report: State of Falcon |
| Get Host | Investigate: Look into an Alert<br>Contain: Isolate a Host<br>Recover: Scan a Host and Give Its Network Back<br>Watch: Put a Host under Closer Watch |
| Get Host History | Investigate: Look into an Alert |
| Contain Hosts | Contain: Isolate a Host |
| Lift Containment | Recover: Scan a Host and Give Its Network Back |
| Update Host Tags | Watch: Put a Host under Closer Watch |
| List Host Groups | Watch: Put a Host under Closer Watch |
| Update Host Group | Watch: Put a Host under Closer Watch |
| Search Indicators | Block: Stop a File on All Hosts<br>Unblock: Remove an Indicator<br>Release: Give Back a Quarantined File |
| Create Indicators | Block: Stop a File on All Hosts<br>Release: Give Back a Quarantined File |
| Update Indicators | Block: Stop a File on All Hosts<br>Release: Give Back a Quarantined File |
| Delete Indicators | Unblock: Remove an Indicator |
| Find Hosts by Indicator | Investigate: Look into an Alert<br>Block: Stop a File on All Hosts |
| Get Processes | Investigate: Look into an Alert |
| Run Command on Host | Collect: Evidence from a Host<br>Collect: Run a Saved Script, Even if the Host Is Offline |
| Get Command Result | Collect: Run a Saved Script, Even if the Host Is Offline |
| Get File from Host | Collect: Evidence from a Host |
| List Response Scripts and Files | Collect: Run a Saved Script, Even if the Host Is Offline |
| Close Session | Collect: Evidence from a Host |
| Search Quarantined Files | Release: Give Back a Quarantined File |
| Update Quarantined Files | Release: Give Back a Quarantined File |
| Start Scan | Recover: Scan a Host and Give Its Network Back |
| Get Scan | Recover: Scan a Host and Give Its Network Back |
| Search Vulnerabilities | Investigate: Look into an Alert<br>Report: State of Falcon |
| Search Cases | Close: Finish a Case and Its Alerts<br>Report: State of Falcon |
| Get Case | Escalate: Open a Case for a Host<br>Close: Finish a Case and Its Alerts |
| Create Case | Escalate: Open a Case for a Host |
| Update Case | Close: Finish a Case and Its Alerts |
| Search Events | Investigate: Look into an Alert |
| List Users | Escalate: Open a Case for a Host |
| Call Any Falcon API | Report: State of Falcon |
