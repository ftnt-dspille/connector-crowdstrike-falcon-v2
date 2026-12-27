## 1.0.12

- The description of an ingested alert is a card: how serious, who and where, what happened, and the process tree and details without table lines.
- Alerts of network products such as FortiNDR say in plain words what the device did, what to check, and how unusual that is. They reach Falcon with only a name, an address and the link of a MITRE page.

## 1.0.11

- Ingested alerts have a description that shows severity, whether the sensor blocked it, who and where, the process tree, connections and CrowdStrike's priority.
- The ingestion fills about 40 fields of the alert: type, kill chain phase, source and destination, process, parent process, decoded PowerShell command and more.
- The ingestion also brings in later changes from Falcon, and keeps the severity, type, phase and status that were set in FortiSOAR.
- The use-case playbooks start from the open alert and write their result on it as a comment.
- Investigate finds the host behind an alert of another product, such as FortiNDR, by its address, and suggests the next step.
- New use cases: close repeats of a false alarm, look for a list of indicators on all hosts, rank the exploited vulnerabilities, close an alert on both sides, and follow what was closed in Falcon.
- Four automatic playbooks, switched off when installed: investigate new alerts, ask to isolate, close known false alarms, close in Falcon what is closed in FortiSOAR.
- Isolate a Host notes the isolation on the alert in Falcon.

## 1.0.4

- Find Hosts by Indicator no longer fails when all hosts that saw the indicator were removed from Falcon since.
- Fetch Alerts fills the hostname and IP address of alerts that come from other vendors' products.

## 1.0.3

- First version: 35 operations, alert ingestion and 12 use-case playbooks.
