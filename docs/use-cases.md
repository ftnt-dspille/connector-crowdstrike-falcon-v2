# Use cases

The connector ships the collection "Sample - CrowdStrike Falcon v2". Each playbook does one job end to end and writes a plain-language `summary`.
Run it from the Execute menu of an open alert: it takes the host, file or alert from there and writes its result on the alert as a comment. Playbooks that
cut off, block, release or delete something ask a person first; a no ends the playbook without a change. Clone a playbook before you change it.

The scopes are the smallest set for that playbook, from the scope CrowdStrike documents for each call. They are not verified one by one on a real tenant yet.

## Investigate: Look into an Alert

Problem: an alert says what fired, not how far it went or what to do. Starts from the open alert. Finds its host, also when the alert came from another product such as FortiNDR and names only an address. Reads who signed in, what ran in the ten minutes around the alert, where else the file was seen, the other open alerts of the host and its vulnerabilities that are being exploited. Suggests the next step and writes it on the alert. Tells you when the device has no CrowdStrike sensor. Changes nothing in Falcon.

- **Chains:** Get Alerts, Search Hosts, Get Host, Search Alerts, Get Host History, Find Hosts by Indicator, Get Processes, Search Events, Search Vulnerabilities
- **Read scopes:** Alerts: READ, Hosts: READ, IOC Management: READ, IOCs (Indicators of Compromise): READ, NGSIEM: READ, Vulnerabilities: READ
- **Write scopes:** NGSIEM: WRITE
- **Asks a person:** no

## Triage: Close Repeats of a False Alarm

Problem: one harmless finding fires again and again and hides the alerts that matter. Starts from one alert, finds every open alert with the same name from the same source, shows a person how many there are and since when, and closes them together after a yes: in Falcon with a comment and the tag false_positive, and in FortiSOAR. An alert that has no repeats, and a no, change nothing.

- **Chains:** Get Alerts, Search Alerts, Update Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** Alerts: WRITE
- **Asks a person:** yes

## Contain: Isolate a Host

Problem: a compromised host must leave the network now, but not by accident. Shows a person which host it is, contains it after a yes, waits, reads the status back and notes it on the alert in Falcon. A host that is unknown or contained already, and a no, end without a change.

- **Chains:** Get Host, Contain Hosts, Update Alerts
- **Read scopes:** Hosts: READ
- **Write scopes:** Alerts: WRITE, Hosts: WRITE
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

## Block: Stop a File on All Hosts

Problem: a malicious file should not run anywhere. Shows a person where the file was seen, then blocks its hash everywhere: it changes the indicator if there is one, and creates it if not. Then it reads the indicator back.

- **Chains:** Find Hosts by Indicator, Search Indicators, Update Indicators, Create Indicators
- **Read scopes:** Hosts: READ, IOC Management: READ
- **Write scopes:** IOC Management: WRITE
- **Asks a person:** yes

## Hunt: Look for Indicators on All Hosts

Problem: a threat report lists hashes, domains and addresses, and somebody asks whether we are affected. Checks up to 50 indicators against all hosts, says which were seen and where, and after a yes adds the new ones to Falcon: hashes are blocked, domains and addresses raise a detection. Indicators that Falcon has already stay as they are.

- **Chains:** Find Hosts by Indicator, Search Indicators, Create Indicators
- **Read scopes:** Hosts: READ, IOC Management: READ
- **Write scopes:** IOC Management: WRITE
- **Asks a person:** yes

## Escalate: Open a Case for a Host

Problem: several alerts of a host belong together. Finds the open alerts of the host, opens a case with them as evidence, gives it to an analyst, sets the alerts to In Progress and reads the case back. A host without open alerts, or an unknown analyst, ends without a case.

- **Chains:** Search Alerts, List Users, Create Case, Update Alerts, Get Case
- **Read scopes:** Alerts: READ, Cases: READ, User management: READ
- **Write scopes:** Alerts: WRITE, Cases: WRITE
- **Asks a person:** no

## Close: End an Alert on Both Sides

Problem: an alert is closed in FortiSOAR but stays open in Falcon, so the next analyst looks at it again. Closes the open alert in both with the same verdict and notes; in Falcon the verdict is a tag. An alert that is closed in Falcon already is only closed in FortiSOAR.

- **Chains:** Get Alerts, Update Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** Alerts: WRITE
- **Asks a person:** no

## Close: Finish a Case and Its Alerts

Problem: a case is closed while its alerts stay open, or the other way round. Closes the alerts of the case and then the case, with the outcome as a comment on both, and checks that the case is among the closed ones.

- **Chains:** Get Case, Update Alerts, Update Case, Search Cases
- **Read scopes:** Cases: READ
- **Write scopes:** Alerts: WRITE, Cases: WRITE
- **Asks a person:** no

## Recover: Scan a Host and Give Its Network Back

Problem: a contained host should come back only when it is clean. Scans the paths you name, and lifts the containment only when the scan finished, looked at files, found none malicious, and a person agrees. Otherwise the host stays contained and the summary says why.

- **Chains:** Get Host, Start Scan, Get Scan, Lift Containment
- **Read scopes:** Hosts: READ, On-demand scans (ODS): READ
- **Write scopes:** Hosts: WRITE, On-demand scans (ODS): WRITE
- **Asks a person:** yes

## Watch: Put a Host under Closer Watch

Problem: a host that was attacked once should get stricter policies for a while. Puts it into the static host group that has those policies, tags it, and reads both back.

- **Chains:** Get Host, List Host Groups, Update Host Group, Update Host Tags
- **Read scopes:** Host groups: READ, Hosts: READ
- **Write scopes:** Host groups: WRITE, Hosts: WRITE
- **Asks a person:** no

## Release: Give Back a Quarantined File

Problem: Falcon quarantined a file that people need. Shows a person the file, allows its hash, so that it is not taken again, releases it everywhere and reads the state back.

- **Chains:** Search Quarantined Files, Search Indicators, Update Indicators, Create Indicators, Update Quarantined Files
- **Read scopes:** IOC Management: READ, Quarantined Files: READ
- **Write scopes:** IOC Management: WRITE, Quarantined Files: WRITE
- **Asks a person:** yes

## Unblock: Remove an Indicator

Problem: an indicator hits something harmless. Shows a person the indicator, deletes it after a yes and checks that it is gone.

- **Chains:** Search Indicators, Delete Indicators
- **Read scopes:** IOC Management: READ
- **Write scopes:** IOC Management: WRITE
- **Asks a person:** yes

## Prioritise: Vulnerabilities to Fix First

Problem: Falcon lists thousands of vulnerabilities and nobody can patch them all. Takes the open ones that are known to be exploited, ranks them by the number of hosts that have them, and opens one FortiSOAR task with the first ten: the hosts, the score and the affected product. Changes nothing in Falcon.

- **Chains:** Search Vulnerabilities
- **Read scopes:** Vulnerabilities: READ
- **Write scopes:** none
- **Asks a person:** no

## Report: State of Falcon

Problem: the morning round through the Falcon console takes time. Counts new high alerts, names the alerts that repeat most, and counts open cases, contained hosts, hosts silent for a week and vulnerabilities that are being exploited. Changes nothing.

- **Chains:** Search Alerts, Search Cases, Search Hosts, Search Vulnerabilities, Call Any Falcon API
- **Read scopes:** Alerts: READ, Cases: READ, Hosts: READ, Vulnerabilities: READ
- **Write scopes:** none
- **Asks a person:** no

## Respond: Look a Host Over

Problem: an alert says what was detected, not what is running on the host now. Looks the host over through real time response: processes, connections, logins, what starts by itself and new files in temporary folders. Writes what deserves a look on the alert, worst first. Changes nothing.

- **Chains:** Triage Host
- **Read scopes:** Hosts: READ, Real time response: READ
- **Write scopes:** Real time response (admin): WRITE
- **Asks a person:** no

## Respond: Isolate and Clean Up a Host

Problem: an infected host needs many steps in the right order. Looks the host over, shows a person what it found, and on a yes isolates the host, removes what starts the program, stops it and deletes its file. Then it looks again. The host gets its network back only when nothing is left; otherwise it stays isolated and the summary says what remains.

- **Chains:** Triage Host, Contain Hosts, Clean Up Host, Lift Containment
- **Read scopes:** Hosts: READ, Real time response: READ
- **Write scopes:** Hosts: WRITE, Real time response (admin): WRITE
- **Asks a person:** yes

## Hunt: Find a File on Hosts Now and Remove It

Problem: Falcon knows where a file ran, not where it still lies. Searches the hosts live for a file by SHA256, path or name, shows a person where it is, and on a yes stops its programs and deletes it everywhere. Without hosts it takes those where Falcon has seen the SHA256. Then it searches again.

- **Chains:** Find Hosts by Indicator, Find File or Process on Hosts, Clean Up Host
- **Read scopes:** Hosts: READ, IOC Management: READ, Real time response: READ
- **Write scopes:** Real time response (admin): WRITE
- **Asks a person:** yes

## Respond: Lock a Local User on a Host

Problem: an intruder uses a local account that no directory controls. On a yes it locks the account on the host and ends its sessions. Run it again with "unlock" to give the account back. It refuses built-in administrators and system accounts.

- **Chains:** Clean Up Host
- **Read scopes:** Hosts: READ, Real time response: READ
- **Write scopes:** Real time response (admin): WRITE
- **Asks a person:** yes

## Run: Your Own Script on Many Hosts

Problem: a question or a fix that has no button. Paste a script, name the hosts, and after a yes it runs on all of them at the same time. The output and exit code of each host come back as a table. An offline host is named, not forgotten.

- **Chains:** Run Script on Hosts
- **Read scopes:** Hosts: READ, Real time response: READ
- **Write scopes:** Real time response (admin): WRITE
- **Asks a person:** yes

## Run: Start a Falcon Workflow

Problem: your team has built an automation in CrowdStrike Fusion, and the analyst has to change consoles to start it. Name the workflow; its inputs are filled from the open alert where the names fit (host, user, message), and you can give the others. After a yes it runs in Falcon, and its result and any failed action come back on the alert. A workflow that is switched off or that starts by itself is refused.

- **Chains:** List Workflows, Start Workflow, Get Workflow Run
- **Read scopes:** Workflow: READ
- **Write scopes:** Workflow: WRITE
- **Asks a person:** yes

## Fix: Retry Failed Falcon Workflow Runs

Problem: a service was down for an hour, and the Fusion workflows that needed it failed without anybody noticing. Lists the runs that failed in the last day, or the period you give, and after a yes retries each one from where it stopped. Says which ones work now and which still fail.

- **Chains:** List Workflow Runs, Retry or Cancel Workflow Run
- **Read scopes:** Workflow: READ
- **Write scopes:** Workflow: WRITE
- **Asks a person:** yes

## Contain: Pause a Falcon Workflow That Misfires

Problem: a Fusion workflow floods a channel or acts on the wrong hosts, and every minute counts. Shows what it is and how often it ran in the last day, and after a yes switches it off and stops the runs that are still going. Reads back that it is off. Run it again to switch the workflow back on.

- **Chains:** List Workflows, List Workflow Runs, Enable or Disable Workflow
- **Read scopes:** Workflow: READ
- **Write scopes:** Workflow: WRITE
- **Asks a person:** yes

## Automatic: Investigate New Alerts

Runs the playbook "Investigate: Look into an Alert" by itself on every new alert from CrowdStrike of at least the severity in the step Settings (40 is Medium), so that the comment with the findings and the next step is there before anybody opens the alert. Skips alerts older than a day, so that a first import does not start hundreds of runs. Switched off when it is installed: open the playbook and make it active.

- **Chains:** Get Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** none
- **Asks a person:** no

## Automatic: Ask to Isolate on a Serious Alert

When a new CrowdStrike alert is critical, or high and the sensor did not stop it, starts "Contain: Isolate a Host" by itself. That playbook still asks a person before it isolates anything. Skips alerts older than a day, alerts without a CrowdStrike sensor, and hosts that are isolated already. Switched off when it is installed: open the playbook and make it active.

- **Chains:** Get Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** none
- **Asks a person:** no

## Automatic: Look a Host Over on a Serious Alert

When a new CrowdStrike alert is critical, or high and the sensor did not stop it, runs "Respond: Look a Host Over" by itself, so that what runs on the host is on the alert while it is still running. Changes nothing on the host. Skips alerts older than a day and alerts without a CrowdStrike sensor. Switched off when it is installed: open the playbook and make it active.

- **Chains:** Get Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** none
- **Asks a person:** no

## Automatic: Close a Known False Alarm

When a new CrowdStrike alert has the same name and the same source as one that an analyst closed as a false alarm in the last 30 days, closes it in Falcon and in FortiSOAR and says so in a comment. It learns from "Triage: Close Repeats of a False Alarm" and "Close: End an Alert on Both Sides", which set the tag false_positive in Falcon. Never closes a critical alert. Switched off when it is installed: open the playbook and make it active.

- **Chains:** Get Alerts, Search Alerts, Update Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** Alerts: WRITE
- **Asks a person:** no

## Automatic: Close in Falcon What Is Closed Here

When somebody closes a CrowdStrike alert in FortiSOAR, by hand or through a playbook, closes it in Falcon too, with the closure reason and notes as a comment and the reason as a tag. An alert that is closed in Falcon already stays as it is. Switched off when it is installed: open the playbook and make it active.

- **Chains:** Get Alerts, Update Alerts
- **Read scopes:** Alerts: READ
- **Write scopes:** Alerts: WRITE
- **Asks a person:** no

## Close: Follow What Was Closed in Falcon

Problem: a colleague closes alerts in the Falcon console and FortiSOAR still shows them as open. Reads the alerts that were closed in Falcon in the last two days and closes the ones that are still open in FortiSOAR, with the matching reason. Run it by hand, or put it on a schedule, for example every hour. Changes nothing in Falcon.

- **Chains:** Search Alerts
- **Read scopes:** Alerts: READ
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
| Search Alerts | Investigate: Look into an Alert<br>Triage: Close Repeats of a False Alarm<br>Escalate: Open a Case for a Host<br>Report: State of Falcon<br>Automatic: Close a Known False Alarm<br>Close: Follow What Was Closed in Falcon |
| Get Alerts | Investigate: Look into an Alert<br>Triage: Close Repeats of a False Alarm<br>Close: End an Alert on Both Sides<br>Automatic: Investigate New Alerts<br>Automatic: Ask to Isolate on a Serious Alert<br>Automatic: Look a Host Over on a Serious Alert<br>Automatic: Close a Known False Alarm<br>Automatic: Close in Falcon What Is Closed Here |
| Update Alerts | Triage: Close Repeats of a False Alarm<br>Contain: Isolate a Host<br>Escalate: Open a Case for a Host<br>Close: End an Alert on Both Sides<br>Close: Finish a Case and Its Alerts<br>Automatic: Close a Known False Alarm<br>Automatic: Close in Falcon What Is Closed Here |
| Fetch Alerts | Data Ingestion |
| Search Hosts | Investigate: Look into an Alert<br>Report: State of Falcon |
| Get Host | Investigate: Look into an Alert<br>Contain: Isolate a Host<br>Recover: Scan a Host and Give Its Network Back<br>Watch: Put a Host under Closer Watch |
| Get Host History | Investigate: Look into an Alert |
| Contain Hosts | Contain: Isolate a Host<br>Respond: Isolate and Clean Up a Host |
| Lift Containment | Recover: Scan a Host and Give Its Network Back<br>Respond: Isolate and Clean Up a Host |
| Update Host Tags | Watch: Put a Host under Closer Watch |
| List Host Groups | Watch: Put a Host under Closer Watch |
| Update Host Group | Watch: Put a Host under Closer Watch |
| Search Indicators | Block: Stop a File on All Hosts<br>Hunt: Look for Indicators on All Hosts<br>Release: Give Back a Quarantined File<br>Unblock: Remove an Indicator |
| Create Indicators | Block: Stop a File on All Hosts<br>Hunt: Look for Indicators on All Hosts<br>Release: Give Back a Quarantined File |
| Update Indicators | Block: Stop a File on All Hosts<br>Release: Give Back a Quarantined File |
| Delete Indicators | Unblock: Remove an Indicator |
| Find Hosts by Indicator | Investigate: Look into an Alert<br>Block: Stop a File on All Hosts<br>Hunt: Look for Indicators on All Hosts<br>Hunt: Find a File on Hosts Now and Remove It |
| Get Processes | Investigate: Look into an Alert |
| Run Command on Host | Collect: Evidence from a Host<br>Collect: Run a Saved Script, Even if the Host Is Offline |
| Get Command Result | Collect: Run a Saved Script, Even if the Host Is Offline |
| Get File from Host | Collect: Evidence from a Host |
| Run Script on Hosts | Run: Your Own Script on Many Hosts |
| Triage Host | Respond: Look a Host Over<br>Respond: Isolate and Clean Up a Host |
| Find File or Process on Hosts | Hunt: Find a File on Hosts Now and Remove It |
| Clean Up Host | Respond: Isolate and Clean Up a Host<br>Hunt: Find a File on Hosts Now and Remove It<br>Respond: Lock a Local User on a Host |
| List Response Scripts and Files | Collect: Run a Saved Script, Even if the Host Is Offline |
| Close Session | Collect: Evidence from a Host |
| Search Quarantined Files | Release: Give Back a Quarantined File |
| Update Quarantined Files | Release: Give Back a Quarantined File |
| Start Scan | Recover: Scan a Host and Give Its Network Back |
| Get Scan | Recover: Scan a Host and Give Its Network Back |
| Search Vulnerabilities | Investigate: Look into an Alert<br>Prioritise: Vulnerabilities to Fix First<br>Report: State of Falcon |
| Search Cases | Close: Finish a Case and Its Alerts<br>Report: State of Falcon |
| Get Case | Escalate: Open a Case for a Host<br>Close: Finish a Case and Its Alerts |
| Create Case | Escalate: Open a Case for a Host |
| Update Case | Close: Finish a Case and Its Alerts |
| Search Events | Investigate: Look into an Alert |
| List Users | Escalate: Open a Case for a Host |
| List Workflows | Run: Start a Falcon Workflow<br>Contain: Pause a Falcon Workflow That Misfires |
| Start Workflow | Run: Start a Falcon Workflow |
| Get Workflow Run | Run: Start a Falcon Workflow |
| List Workflow Runs | Fix: Retry Failed Falcon Workflow Runs<br>Contain: Pause a Falcon Workflow That Misfires |
| Retry or Cancel Workflow Run | Fix: Retry Failed Falcon Workflow Runs |
| Enable or Disable Workflow | Contain: Pause a Falcon Workflow That Misfires |
| Call Any Falcon API | Report: State of Falcon |
