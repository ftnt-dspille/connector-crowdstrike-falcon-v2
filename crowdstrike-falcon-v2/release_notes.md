## 1.0.15

- The description of an ingested alert uses the same card as the FortiNDR Cloud connector: title and labels on top, then the detection, what ran and a table of indicators.
- Alerts of network products such as FortiNDR say in plain words what the device did, what to check, and how unusual that is. They reach Falcon with only a name, an address and the link of a MITRE page.
- An alert of a network product has the address of the device in its name when Falcon knows no host name.
- The ingestion also fills the destination domain.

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
