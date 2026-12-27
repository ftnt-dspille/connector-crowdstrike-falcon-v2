# Permissions

API client scopes per operation, the smallest set that works. Source: the scope printed with each call in CrowdStrike's API reference
(developer.crowdstrike.com/api-reference). All of them are documented, none is verified by a run with only that scope on a real tenant yet.

| Operation | Scopes | Only when | Changes something |
|---|---|---|---|
| Search Alerts | Alerts: READ |  | no |
| Get Alerts | Alerts: READ |  | no |
| Update Alerts | Alerts: WRITE |  | yes |
| Fetch Alerts | Alerts: READ |  | no |
| Search Hosts | Hosts: READ | Host groups: READ: Host Group is a name | no |
| Get Host | Hosts: READ |  | no |
| Get Host History | Hosts: READ |  | no |
| Contain Hosts | Hosts: READ<br>Hosts: WRITE |  | yes |
| Lift Containment | Hosts: READ<br>Hosts: WRITE |  | yes |
| Update Host Tags | Hosts: WRITE | Hosts: READ: a host is given by name or address | yes |
| List Host Groups | Host groups: READ |  | no |
| Update Host Group | Host groups: WRITE | Host groups: READ: Host Group is a name<br>Hosts: READ: a host is given by name or address | yes |
| Search Indicators | IOC Management: READ |  | no |
| Create Indicators | IOC Management: WRITE | Host groups: READ: Host Groups are names | yes |
| Update Indicators | IOC Management: WRITE | IOC Management: READ: Values are given<br>Host groups: READ: Host Groups are names | yes |
| Delete Indicators | IOC Management: WRITE | IOC Management: READ: Values are given | yes |
| Find Hosts by Indicator | Hosts: READ<br>IOC Management: READ |  | no |
| Get Processes | IOCs (Indicators of Compromise): READ | IOC Management: READ: Indicator and Host are given<br>Hosts: READ: a host is given by name or address | no |
| Run Command on Host | Real time response: READ | Real time response: WRITE: the command changes something: cp, get, kill, mkdir, mv, reg, restart, rm, runscript with -CloudFile, zip<br>Real time response (admin): WRITE: the command is put, run, put-and-run or runscript with -Raw<br>Hosts: READ: a host is given by name or address | depends |
| Get Command Result | Real time response: READ | Real time response: WRITE: Level is Active Responder<br>Real time response (admin): WRITE: Level is Administrator | no |
| Get File from Host | Real time response: READ<br>Real time response: WRITE | Hosts: READ: a host is given by name or address | no |
| Run Script on Hosts | Hosts: READ<br>Real time response (admin): WRITE<br>Real time response: READ |  | yes |
| Triage Host | Hosts: READ<br>Real time response (admin): WRITE<br>Real time response: READ |  | yes |
| Find File or Process on Hosts | Hosts: READ<br>Real time response (admin): WRITE<br>Real time response: READ |  | yes |
| Clean Up Host | Hosts: READ<br>Real time response (admin): WRITE<br>Real time response: READ |  | yes |
| List Response Scripts and Files | Real time response (admin): WRITE |  | no |
| Close Session | Real time response: READ |  | yes |
| Search Quarantined Files | Quarantined Files: READ |  | no |
| Update Quarantined Files | Quarantined Files: WRITE |  | yes |
| Start Scan | On-demand scans (ODS): WRITE | Host groups: READ: Host Groups are names<br>Hosts: READ: a host is given by name or address | yes |
| Get Scan | On-demand scans (ODS): READ |  | no |
| Search Vulnerabilities | Vulnerabilities: READ | Hosts: READ: a host is given by name or address | no |
| Search Cases | Cases: READ |  | no |
| Get Case | Cases: READ |  | no |
| Create Case | Cases: WRITE | User management: READ: Assign To is given | yes |
| Update Case | Cases: READ<br>Cases: WRITE | User management: READ: Assign To is given | yes |
| Search Events | NGSIEM: READ<br>NGSIEM: WRITE |  | no |
| List Users | User management: READ |  | no |
| List Workflows | Workflow: READ |  | no |
| Start Workflow | Workflow: READ<br>Workflow: WRITE |  | yes |
| Get Workflow Run | Workflow: READ |  | no |
| List Workflow Runs | Workflow: READ |  | no |
| Retry or Cancel Workflow Run | Workflow: READ<br>Workflow: WRITE |  | yes |
| Enable or Disable Workflow | Workflow: READ<br>Workflow: WRITE |  | yes |
| Call Any Falcon API | those of the call |  | depends |

Notes:

- Search Events needs NGSIEM: WRITE because starting a search is a POST. It does not change data.
- List Response Scripts and Files needs Real time response (admin): WRITE, broader than reading: CrowdStrike has no read scope for it.
- The lists of users and host groups in the playbook editor need User management: READ and Host groups: READ. Without them, type the value.
- The health check needs Alerts: READ or Hosts: READ.
