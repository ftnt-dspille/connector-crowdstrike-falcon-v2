## 1.0.5

- The use-case playbooks start from the open alert and write their result on it as a comment.
- Investigate finds the host behind an alert of another product, such as FortiNDR, by its address, and suggests the next step.
- Four new use cases: close repeats of a false alarm, look for a list of indicators on all hosts, rank the exploited vulnerabilities, and close an alert in FortiSOAR and Falcon together.
- Isolate a Host notes the isolation on the alert in Falcon.

## 1.0.4

- Find Hosts by Indicator no longer fails when all hosts that saw the indicator were removed from Falcon since.
- Fetch Alerts fills the hostname and IP address of alerts that come from other vendors' products.

## 1.0.3

- First version: 35 operations, alert ingestion and 12 use-case playbooks.
