"""What each operation returns, as pydantic models. Fields CrowdStrike adds later are kept. The connector itself does not need pydantic."""
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class Model(BaseModel):
    model_config = ConfigDict(extra='allow')


class Device(Model):
    device_id: str
    hostname: Optional[str] = None
    local_ip: Optional[str] = None
    os_version: Optional[str] = None
    platform_name: Optional[str] = None
    status: Optional[str] = None
    groups: Optional[List[str]] = None
    tags: Optional[List[str]] = None


class Alert(Model):
    composite_id: str
    severity: int
    severity_name: str
    status: str
    created_timestamp: str
    display_name: Optional[str] = None
    device: Optional[Dict[str, Any]] = None
    tactic: Optional[str] = None
    technique: Optional[str] = None
    sha256: Optional[str] = None
    comments: Optional[List[Dict[str, Any]]] = None


class FlatAlert(Model):
    composite_id: str
    display_name: str
    severity_name: str
    created_timestamp: str
    host_id: str
    hostname: str
    raw: Dict[str, Any]


class Indicator(Model):
    id: str
    type: str
    value: str
    action: str
    severity: Optional[str] = None
    platforms: Optional[List[str]] = None
    applied_globally: Optional[bool] = None


class Case(Model):
    id: str
    name: str
    status: str
    severity: int
    tags: Optional[List[str]] = None
    evidence: Optional[Dict[str, Any]] = None


class Group(Model):
    id: str
    name: str
    group_type: str


class Scan(Model):
    id: str
    status: str
    filecount: Optional[Dict[str, int]] = None


class User(Model):
    uuid: str
    uid: str


class QuarantinedFile(Model):
    id: str
    sha256: str
    state: str
    aid: Optional[str] = None
    hostname: Optional[str] = None


class Vulnerability(Model):
    id: str
    aid: str
    status: str
    cve: Dict[str, Any]


class Contained(Model):
    device_id: str
    hostname: Optional[str] = None
    status: Optional[str] = None
    status_before: Optional[str] = None


class Alerts(Model):
    alerts: List[Alert]


class FlatAlerts(Model):
    alerts: List[FlatAlert]


class Updated(Model):
    updated: int


class Host(Model):
    host: Device


class Hosts(Model):
    hosts: List[Device]


class HostHistory(Model):
    kind: str
    hosts: List[Dict[str, Any]]


class Containment(Model):
    finished: bool
    hosts: List[Contained]


class Tagged(Model):
    action: str
    hosts: List[Dict[str, Any]]


class Groups(Model):
    total: int
    host_groups: List[Group]


class GroupChange(Model):
    action: str
    host_group: Group


class Indicators(Model):
    indicators: List[Indicator]


class Deleted(Model):
    deleted: int
    indicator_ids: List[str]


class SeenOn(Model):
    host_count: int
    host_ids: List[str]
    hosts: List[Device]


class Processes(Model):
    total: int
    processes: List[Dict[str, Any]]


class CommandOutput(Model):
    cloud_request_id: str
    complete: bool
    succeeded: bool
    stdout: str
    stderr: str


class HostFile(Model):
    host_id: str
    path: str
    sha256: str
    archive_name: str
    archive_password: str


class ScriptResult(Model):
    host_id: str
    hostname: str
    platform: str
    state: str
    exit_code: Optional[int] = None
    stdout: str
    stderr: str


class ScriptRun(Model):
    all_finished: bool
    results: List[ScriptResult]


class Finding(Model):
    severity: str
    reason: str
    kind: str
    what: str
    action: str
    target: str
    check: str


class Triage(Model):
    host_id: str
    hostname: str
    platform: str
    finding_count: int
    worst: str
    findings: List[Finding]
    clean_up: List[Finding]
    processes: List[Dict[str, Any]]
    connections: List[Dict[str, Any]]
    persistence: List[Dict[str, Any]]
    files: List[Dict[str, Any]]


class LiveSearch(Model):
    looked_for: str
    found_on: List[str]
    not_searched: List[str]
    hosts: List[Dict[str, Any]]


class CleanUp(Model):
    host_id: str
    action: str
    target: str
    done: bool
    steps: List[Dict[str, Any]]
    backup: List[Dict[str, Any]]


class ResponseFiles(Model):
    kind: str
    total: int
    files: List[Dict[str, Any]]


class Closed(Model):
    closed: bool
    session_id: str


class QuarantinedFiles(Model):
    total: int
    files: List[QuarantinedFile]


class ScanStarted(Model):
    scan_id: str


class ScanState(Model):
    finished: bool
    scan: Scan


class Vulnerabilities(Model):
    total: int
    vulnerabilities: List[Vulnerability]


class Cases(Model):
    total: int
    cases: List[Case]


class CaseDetail(Model):
    case: Case
    comments: List[Dict[str, Any]]


class CaseChange(Model):
    case_id: str
    case: Case


class Events(Model):
    complete: bool
    returned: int
    more: bool
    events: List[Dict[str, Any]]


class Users(Model):
    total: int
    users: List[User]


class Workflows(Model):
    total: int
    workflows: List[Dict[str, Any]]


class WorkflowRun(Model):
    execution_id: str
    workflow: Optional[str]
    status: str
    finished: bool
    succeeded: bool
    output: Dict[str, Any]
    message: str
    failed_actions: List[str]
    can_retry: bool
    run: Dict[str, Any]


class WorkflowRuns(Model):
    total: int
    looked_at: int
    failed: int
    runs: List[Dict[str, Any]]


class WorkflowChange(Model):
    was_enabled: bool
    workflow: Dict[str, Any]


OPERATION_MODELS = {
    'search_alerts': Alerts, 'get_alerts': Alerts, 'update_alerts': Updated, 'fetch_alerts': FlatAlerts,
    'search_hosts': Hosts, 'get_host': Host, 'get_host_history': HostHistory, 'contain_hosts': Containment, 'lift_containment': Containment,
    'update_host_tags': Tagged, 'list_host_groups': Groups, 'update_host_group': GroupChange,
    'search_indicators': Indicators, 'create_indicators': Indicators, 'update_indicators': Indicators, 'delete_indicators': Deleted,
    'find_hosts_by_indicator': SeenOn, 'get_processes': Processes,
    'run_command': CommandOutput, 'get_command_result': CommandOutput, 'get_file': HostFile, 'run_script': ScriptRun, 'triage_host': Triage, 'find_on_hosts': LiveSearch, 'clean_up_host': CleanUp, 'list_response_files': ResponseFiles, 'close_session': Closed,
    'search_quarantined_files': QuarantinedFiles, 'update_quarantined_files': Updated, 'start_scan': ScanStarted, 'get_scan': ScanState,
    'search_vulnerabilities': Vulnerabilities, 'search_cases': Cases, 'get_case': CaseDetail, 'create_case': CaseChange, 'update_case': CaseChange,
    'search_events': Events, 'list_users': Users, 'list_workflows': Workflows, 'start_workflow': WorkflowRun, 'get_workflow_run': WorkflowRun, 'list_workflow_runs': WorkflowRuns,
    'update_workflow_run': WorkflowRun, 'update_workflow': WorkflowChange, 'call_api': Model,
}
