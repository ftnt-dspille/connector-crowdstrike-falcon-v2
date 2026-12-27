#!/usr/bin/env python3
"""Writes crowdstrike-falcon-v2/info.json and docs/permissions.md. Edit the definitions here, never the generated files.

scripts/scopes.json holds the scope of each API call as printed on developer.crowdstrike.com/api-reference.
scripts/output_schemas.json is written by the test run against the mock (see tests/test_operations.py)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VERSION = '1.0.21'
SCOPES = json.loads((ROOT / 'scripts/scopes.json').read_text())
SCHEMAS = ROOT / 'scripts/output_schemas.json'
SCHEMAS = json.loads(SCHEMAS.read_text()) if SCHEMAS.exists() else {}
INVESTIGATE, CONTAIN, REMEDIATE, OTHER = 'investigation', 'containment', 'remediation', 'miscellaneous'


def field(name, title, kind='text', help='', need=False, **more):
    help = help if need or kind == 'checkbox' or help.startswith('(Optional)') else '(Optional) ' + help
    return {'name': name, 'title': title, 'type': kind, 'required': need, 'editable': True, 'visible': True, 'description': help, 'tooltip': help, **more}


def flag(name, title, help, value=False):
    return field(name, title, 'checkbox', help, value=value)


def pick(name, title, options, help, value=None, need=False, onchange=None):
    more = {'options': options}
    if value:
        more['value'] = value
    if onchange:
        more['onchange'] = onchange
    return field(name, title, 'select', help, need, **more)


def picks(name, title, options, help):
    return field(name, title, 'multiselect', help, options=options)


def user(name='assigned_to', title='Assign To', help='A Falcon user. Pick one, or enter an email address.'):
    return field(name, title, 'select', help, apiOperation='get_user_options', placeholder='j.doe@example.com')


def group(name='host_group', title='Host Group', help='Pick a host group, or enter its name or ID.', need=False):
    return field(name, title, 'select', help, need, apiOperation='get_host_group_options', placeholder='Workstations')


def limit(default=100, most=1000):
    return field('limit', 'Limit', 'integer', 'How many to return, %d at most.' % most, value=default)


def wait(default, help):
    return field('wait_seconds', 'Wait (Seconds)', 'integer', help, value=default)


WORKFLOWS, DEFINITIONS, RUN = '/workflows/', 'GET /workflows/combined/definitions/v1', 'GET /workflows/entities/execution-results/v1'
RUN_ID = field('execution_id', 'Execution ID', 'text', 'ID of the run, from Start Workflow or List Workflow Runs.', True)


def workflow(help, need=True):
    return field('workflow', 'Workflow', 'select', help + ' Pick one, or enter its exact name or ID.', need, apiOperation='get_workflow_options', placeholder='Notify the on-call team')


SEVERITIES = ['Informational', 'Low', 'Medium', 'High', 'Critical']
STATUSES = ['New', 'In Progress', 'Reopened', 'Closed']
PLATFORMS = ['Windows', 'Mac', 'Linux']
OFFSET = field('offset', 'Offset', 'integer', 'How many to skip, to read the next page.', value=0)
FQL = field('filter', 'More Conditions (FQL)', 'text', 'Further conditions in Falcon Query Language. They apply in addition to the fields above.')
NEXT = field('next', 'Next', 'text', 'The value "next" of the answer before, to read the page after it.')
SORT = field('sort', 'Sort', 'text', 'Field and direction. Empty: newest first.', placeholder='severity|desc')
HOST = field('host', 'Host', 'text', 'Hostname, IP address or host ID.', True, placeholder='wks-0142')
HOSTS = field('hosts', 'Hosts', 'text', 'Hostnames, IP addresses or host IDs, separated by commas.', True, placeholder='wks-0142, wks-0143')
ALERT_IDS = field('alert_ids', 'Alert IDs', 'text', 'Composite IDs of the alerts, separated by commas.', True)
COMMENT = field('comment', 'Comment', 'text', 'Kept in the audit log of CrowdStrike.')
AFTER = 'A date, or a period such as 24h or 7d.'
LEVEL = ['Read', 'Active Responder', 'Administrator']

RULE = [picks('platforms', 'Platforms', PLATFORMS, 'Operating systems it applies to.'),
        pick('severity', 'Severity', SEVERITIES, 'Severity of the detections it causes.'),
        field('host_groups', 'Host Groups', 'text', 'Names or IDs of the only host groups it applies to, separated by commas. Empty: all hosts.'),
        field('expiration', 'Expiration', 'text', 'When it stops: a date, or a time from now such as 30d. Empty: never.', placeholder='30d'),
        field('description', 'Description', 'text', 'Why it is there.'), field('source', 'Source', 'text', 'Where it comes from.'),
        field('tags', 'Tags', 'text', 'Tags, separated by commas.'), COMMENT]
ACTIONS = ['Detect Only', 'Block', 'Block, Hide Detection', 'Allow', 'No Action']
RTR = '/real-time-response/entities/'
SESSION = ['POST %ssessions/v1' % RTR, 'DELETE %ssessions/v1' % RTR]
NAMES = 'GET /devices/queries/devices/v1'
SCRIPT = SESSION + ['POST /devices/entities/devices/v2', 'POST %sadmin-command/v1' % RTR, 'GET %sadmin-command/v1' % RTR]
GROUP_NAMES = 'GET /devices/queries/host-groups/v1'

# operation: title, what it does, category, API calls it always makes, fields, API calls only some inputs need: (calls, when)
OPERATIONS = {
    'search_alerts': ('Search Alerts', 'Finds alerts by status, severity, host, tactic, technique, user or time, and returns them in full.', INVESTIGATE,
                      ['GET /alerts/queries/alerts/v2', 'POST /alerts/entities/alerts/v2'], [
        picks('status', 'Status', STATUSES, 'Empty: any.'), pick('minimum_severity', 'Minimum Severity', SEVERITIES, 'This severity and above.'),
        field('hostname', 'Hostname', 'text', 'Name of the host. * stands for any text.'), field('tactic', 'Tactic', 'text', 'MITRE ATT&CK tactic, for example Execution.'),
        field('technique', 'Technique', 'text', 'MITRE ATT&CK technique, for example PowerShell.'),
        field('product', 'Product', 'text', 'Which part of Falcon raised it: epp, idp, xdr, overwatch, ngsiem and others.'),
        field('assigned_to', 'Assigned To', 'text', 'Email address of the user it is assigned to.'), field('created_after', 'Created After', 'text', AFTER, placeholder='24h'),
        field('created_before', 'Created Before', 'text', AFTER), field('query', 'Contains', 'text', 'A text anywhere in the alert.'), FQL,
        flag('include_hidden', 'Include Hidden', 'Also return alerts hidden from the console.'), SORT, limit(), OFFSET]),
    'get_alerts': ('Get Alerts', 'Returns alerts by ID. IDs that do not exist are listed under errors.', INVESTIGATE, ['POST /alerts/entities/alerts/v2'], [ALERT_IDS]),
    'update_alerts': ('Update Alerts', 'Changes status, owner, tags or visibility of alerts, or adds a comment. All changes of a run apply together.', REMEDIATE,
                      ['PATCH /alerts/entities/alerts/v3'], [
        ALERT_IDS, pick('status', 'Status', STATUSES, 'Empty: leave it.'), user(), flag('unassign', 'Unassign', 'Take the owner away.'),
        field('add_tags', 'Add Tags', 'text', 'Tags, separated by commas.'), field('remove_tags', 'Remove Tags', 'text', 'Tags, separated by commas.'),
        field('comment', 'Comment', 'textarea', 'Shown in the history of the alert.'), pick('visibility', 'Visibility', ['Show', 'Hide'], 'Show or hide it in the console. Empty: leave it.')]),
    'fetch_alerts': ('Fetch Alerts', 'For Data Ingestion: returns every alert since a time, oldest first, with fields ready for mapping. Reads all pages.', INVESTIGATE,
                     ['POST /alerts/combined/alerts/v1'], [
        field('since', 'Since', 'text', 'A date, epoch seconds, or a period such as 24h. Empty: 24h.', placeholder='24h'),
        pick('time_field', 'Time Field', ['Created', 'Updated'], 'Which time of the alert counts.', 'Created'),
        pick('minimum_severity', 'Minimum Severity', SEVERITIES, 'This severity and above.'), field('product', 'Product', 'text', 'Only alerts of these products, for example epp, idp.'),
        FQL, field('max_alerts', 'Maximum Alerts', 'integer', 'Stop after this many, 10000 at most. "more" then says that there are others.', value=1000)]),
    'search_hosts': ('Search Hosts', 'Finds hosts by name, address, platform, containment, user, group or time, and returns them in full.', INVESTIGATE, ['GET /devices/combined/devices/v1'], [
        field('hostname', 'Hostname', 'text', 'Name of the host. * stands for any text.'), field('ip_address', 'IP Address', 'text', 'Local or external address.'),
        pick('platform', 'Platform', PLATFORMS, 'Empty: any.'), pick('containment', 'Containment', ['Normal', 'Containment Pending', 'Contained', 'Lift Pending'], 'Empty: any.'),
        field('last_login_user', 'Last User', 'text', 'Name of the user who signed in last. * stands for any text.'), group(),
        field('tags', 'Tags', 'text', 'Tags with their prefix, for example FalconGroupingTags/finance, separated by commas.'),
        field('last_seen_after', 'Last Seen After', 'text', AFTER), field('last_seen_before', 'Last Seen Before', 'text', AFTER), FQL, SORT, limit(100, 5000), NEXT],
        [([GROUP_NAMES], 'Host Group is a name')]),
    'get_host': ('Get Host', 'Returns one host with its details and whether it is online.', INVESTIGATE, ['POST /devices/entities/devices/v2', 'GET /devices/entities/online-state/v1'], [HOST]),
    'get_host_history': ('Get Host History', 'Returns who signed in to hosts, or which addresses they had.', INVESTIGATE, ['POST /devices/combined/devices/login-history/v2',
                         'POST /devices/combined/devices/network-address-history/v1'], [
        field('hosts', 'Hosts', 'text', 'Up to 10 hostnames, IP addresses or host IDs, separated by commas.', True),
        pick('kind', 'History Of', ['Logins', 'Network Addresses'], 'What to return.', 'Logins', True, {
            'Logins': [field('from', 'From', 'text', AFTER), field('to', 'To', 'text', AFTER), limit(100, 100)], 'Network Addresses': []})]),
    'contain_hosts': ('Contain Hosts', 'Cuts hosts off the network. Only the connection to CrowdStrike and the addresses of your containment policy stay open. Hosts that are contained already are left alone.',
                      CONTAIN, ['POST /devices/entities/devices-actions/v2', 'POST /devices/entities/devices/v2'], [HOSTS, wait(60, 'How long to wait until the hosts are contained. An offline host stays pending until it is back.')]),
    'lift_containment': ('Lift Containment', 'Gives contained hosts their network back.', REMEDIATE, ['POST /devices/entities/devices-actions/v2', 'POST /devices/entities/devices/v2'],
                         [HOSTS, wait(60, 'How long to wait until the hosts are back to normal.')]),
    'update_host_tags': ('Update Host Tags', 'Adds or removes Falcon grouping tags. Dynamic host groups can follow them.', OTHER, ['PATCH /devices/entities/devices/tags/v1'], [
        HOSTS, pick('action', 'Action', ['Add', 'Remove'], 'What to do with the tags.', 'Add', True), field('tags', 'Tags', 'text', 'Tags, separated by commas. The prefix FalconGroupingTags/ is added for you.', True)]),
    'list_host_groups': ('List Host Groups', 'Returns host groups.', INVESTIGATE, ['GET /devices/combined/host-groups/v1'], [field('name', 'Name', 'text', 'Name of the group. * stands for any text.'), FQL, limit(100, 500), OFFSET]),
    'update_host_group': ('Update Host Group', 'Puts hosts into a static host group, or takes them out.', OTHER, ['POST /devices/entities/host-group-actions/v1'], [
        group(help='A static host group: pick one, or enter its name or ID.', need=True), pick('action', 'Action', ['Add', 'Remove'], 'What to do with the hosts.', 'Add', True), HOSTS],
        [([GROUP_NAMES], 'Host Group is a name')]),
    'search_indicators': ('Search Indicators', 'Returns the custom indicators (IOCs) of this Falcon.', INVESTIGATE, ['GET /iocs/combined/indicator/v1'], [
        field('values', 'Values', 'text', 'Hashes, domains or addresses, separated by commas.'), pick('type', 'Type', ['sha256', 'md5', 'domain', 'ipv4', 'ipv6'], 'Empty: any.'),
        pick('action', 'Action', ACTIONS, 'Empty: any.'), pick('severity', 'Severity', SEVERITIES, 'Empty: any.'), field('source', 'Source', 'text', 'Exactly this source.'),
        field('tags', 'Tags', 'text', 'Tags, separated by commas.'), FQL, SORT, limit(100, 2000), OFFSET]),
    'create_indicators': ('Create Indicators', 'Adds hashes, domains or addresses, to be detected, blocked or allowed. The type is found from the value.', CONTAIN, ['POST /iocs/entities/indicators/v1'], [
        field('values', 'Values', 'textarea', 'SHA256, MD5, domains, IPv4 or IPv6 addresses, separated by commas or lines, 200 at most.', True),
        pick('action', 'Action', ACTIONS, 'Domains and addresses can only be detected. Hashes can be blocked and allowed as well.', 'Detect Only', True), *RULE,
        flag('ignore_warnings', 'Ignore Warnings', 'Create it even if CrowdStrike warns, for example about a very common file.')], [([GROUP_NAMES], 'Host Groups are names')]),
    'update_indicators': ('Update Indicators', 'Changes custom indicators, given by value or ID. Empty fields stay as they are.', OTHER, ['PATCH /iocs/entities/indicators/v1'], [
        field('values', 'Values', 'text', 'Hashes, domains or addresses, separated by commas. Give these or Indicator IDs.'), field('indicator_ids', 'Indicator IDs', 'text', 'IDs, separated by commas.'),
        pick('action', 'Action', ACTIONS, 'Empty: leave it.'), pick('applies_to', 'Applies To', ['All Hosts'], 'Empty: leave it. Host Groups below narrow it.'), *RULE],
        [(['GET /iocs/combined/indicator/v1'], 'Values are given'), ([GROUP_NAMES], 'Host Groups are names')]),
    'delete_indicators': ('Delete Indicators', 'Deletes custom indicators, given by value or ID.', REMEDIATE, ['DELETE /iocs/entities/indicators/v1'], [
        field('values', 'Values', 'text', 'Hashes, domains or addresses, separated by commas. Give these or Indicator IDs.'), field('indicator_ids', 'Indicator IDs', 'text', 'IDs, separated by commas.'), COMMENT],
        [(['GET /iocs/combined/indicator/v1'], 'Values are given')]),
    'find_hosts_by_indicator': ('Find Hosts by Indicator', 'Returns the hosts on which a hash, domain or address was seen. No host is a normal answer, not an error.', INVESTIGATE,
                                ['GET /iocs/aggregates/indicators/device-count/v1', 'GET /iocs/queries/indicators/devices/v1', 'POST /devices/entities/devices/v2'], [
        field('value', 'Indicator', 'text', 'A SHA256, MD5, domain, IPv4 or IPv6 address.', True), limit(100, 100)]),
    'get_processes': ('Get Processes', 'Returns processes by ID, or those of a host that touched an indicator.', INVESTIGATE, ['GET /processes/entities/processes/v1'], [
        field('process_ids', 'Process IDs', 'text', 'Falcon process IDs, separated by commas. Give these, or Indicator and Host.'),
        field('value', 'Indicator', 'text', 'A SHA256, MD5, domain, IPv4 or IPv6 address.'), field('host', 'Host', 'text', 'Hostname, IP address or host ID.'), limit(50, 100)],
        [(['GET /iocs/queries/indicators/processes/v1'], 'Indicator and Host are given')]),
    'run_command': ('Run Command on Host', 'Runs a real time response command on a host, waits for its output and closes the session.', REMEDIATE, SESSION + ['POST %scommand/v1' % RTR, 'GET %scommand/v1' % RTR], [
        HOST, field('command', 'Command', 'textarea', 'The command as in the Falcon console, for example: ps, netstat, ls C:\\Users, kill 1234, runscript -CloudFile="Collect".', True, placeholder='ps'),
        pick('level', 'Level', ['Automatic'] + LEVEL, 'The permission to use. Automatic takes the lowest one that has the command.', 'Automatic'),
        flag('queue_offline', 'Queue if Offline', 'If the host is offline, run the command when it comes back. Read the output later with Get Command Result.'),
        wait(60, 'How long to wait for the output. A command that takes longer goes on; read it with Get Command Result.'),
        flag('keep_session', 'Keep Session', 'Leave the session open for further commands. Falcon ends it after 10 minutes without use.')],
        [(['POST %sactive-responder-command/v1' % RTR], 'the command changes something: cp, get, kill, mkdir, mv, reg, restart, rm, runscript with -CloudFile, zip'),
         (['POST %sadmin-command/v1' % RTR], 'the command is put, run, put-and-run or runscript with -Raw')]),
    'get_command_result': ('Get Command Result', 'Returns the output of a command that was queued or took longer than Run Command waited.', INVESTIGATE, ['GET %scommand/v1' % RTR], [
        field('cloud_request_id', 'Request ID', 'text', 'The cloud_request_id that Run Command returned.', True), pick('level', 'Level', LEVEL, 'The level that Run Command returned.', 'Read', True),
        field('session_id', 'Session ID', 'text', 'The session to close when the command is finished.'), wait(0, 'How long to wait for the output.')],
        [(['GET %sactive-responder-command/v1' % RTR], 'Level is Active Responder'), (['GET %sadmin-command/v1' % RTR], 'Level is Administrator')]),
    'get_file': ('Get File from Host', 'Copies a file from a host into FortiSOAR as an attachment: a 7z archive with the password "infected".', INVESTIGATE,
                 SESSION + ['POST %sactive-responder-command/v1' % RTR, 'GET %sfile/v2' % RTR, 'GET %sextracted-file-contents/v1' % RTR], [
        HOST, field('path', 'File Path', 'text', 'Full path of the file on the host.', True, placeholder='C:\\Users\\j.doe\\Downloads\\invoice.docm'),
        wait(120, 'How long to wait for the upload. Raise it for a large file.')]),
    'run_script': ('Run Script on Hosts', 'Runs your own script on one or many hosts at the same time and returns the output and exit code of each. PowerShell on Windows, a shell on Linux and Mac.', REMEDIATE, SCRIPT, [
        HOSTS, field('script', 'Script', 'textarea', 'The text of the script. It runs as SYSTEM or root. It must not have three backticks in a row.', True, placeholder='systemctl status sshd'),
        field('arguments', 'Arguments', 'textarea', 'One per line. The script gets them as $args[0], $args[1] in PowerShell and $1, $2 in a shell. They are quoted for you.'),
        pick('platform', 'Script Is For', ['Any', 'Windows', 'Linux', 'Mac'], 'Hosts of another platform are left alone.', 'Any'),
        field('timeout_seconds', 'Timeout (Seconds)', 'integer', 'Falcon stops the script after this time. 600 at most.', value=60),
        flag('queue_offline', 'Queue if Offline', 'If a host is offline, run the script when it comes back. Read the output later with Get Command Result, Level Administrator.')]),
    'triage_host': ('Triage Host', 'Looks a Windows or Linux host over: processes, connections, logins, what starts by itself, and new programs in temporary folders. Returns them as lists, with what deserves a look first. Changes nothing.', INVESTIGATE, SCRIPT, [
        HOST, field('days', 'Days', 'integer', 'How many days back to look for new files and logins.', value=3)]),
    'find_on_hosts': ('Find File or Process on Hosts', 'Searches hosts, now and live, for a file or a running process by name, path or SHA256. Changes nothing.', INVESTIGATE, SCRIPT, [
        HOSTS, field('value', 'File or Process', 'text', 'A SHA256, a full path, or a name. * in a name stands for any text.', True, placeholder='updater.exe'),
        field('folders', 'Folders', 'text', 'Where to look for a name or SHA256, separated by commas. Empty: the folders of users, programs of users and temporary files.', placeholder='C:\\Users, D:\\Shares')]),
    'clean_up_host': ('Clean Up Host', 'Does one repair on a Windows or Linux host and reports each step. It refuses when the target is not what you named, and returns a copy of a service, task, cron file or registry entry before it removes it.', REMEDIATE, SCRIPT, [
        HOST, pick('action', 'Action', ['Stop Process', 'Remove File', 'Remove Service', 'Remove Cron Line', 'Remove Scheduled Task', 'Remove Run Key', 'Disable Local User', 'Enable Local User'],
                   'Remove File also stops the programs that run from the file. Cron is Linux only; scheduled tasks and Run keys are Windows only.', None, True),
        field('target', 'Target', 'text', 'Process ID, file path, service, cron file, scheduled task with its folder, name of the Run key entry, or user.', True, placeholder='/tmp/updater'),
        field('check', 'Check', 'text', 'What the target must match. Remove File: its SHA256 (required). Remove Cron Line: the line (required). Remove Run Key: the registry key (required). Stop Process: the program name.')]),
    'list_response_files': ('List Response Scripts and Files', 'Returns the scripts and files that real time response can use.', INVESTIGATE, ['GET /real-time-response/queries/scripts/v1', 'GET %sscripts/v1' % RTR], [
        pick('kind', 'Kind', ['Custom Scripts', 'Put Files', 'Falcon Scripts'], 'What to list.', 'Custom Scripts', True), field('name', 'Name', 'text', '* stands for any text.'), FQL, limit(100, 100), OFFSET]),
    'close_session': ('Close Session', 'Closes a real time response session that was kept open.', OTHER, [SESSION[1]], [field('session_id', 'Session ID', 'text', 'The session_id that Run Command returned.', True)]),
    'search_quarantined_files': ('Search Quarantined Files', 'Returns files that Falcon has quarantined.', INVESTIGATE, ['GET /quarantine/queries/quarantined-files/v1', 'POST /quarantine/entities/quarantined-files/GET/v1'], [
        pick('state', 'State', ['Quarantined', 'Released', 'Deleted'], 'Empty: any.'), field('sha256', 'SHA256', 'text', 'Hashes, separated by commas.'),
        field('hostname', 'Hostname', 'text', '* stands for any text.'), field('username', 'User', 'text', '* stands for any text.'), FQL, SORT, limit(100, 500), OFFSET]),
    'update_quarantined_files': ('Update Quarantined Files', 'Releases quarantined files, puts released ones back, or deletes them for good.', REMEDIATE, ['PATCH /quarantine/entities/quarantined-files/v1'], [
        field('file_ids', 'File IDs', 'text', 'IDs from Search Quarantined Files, separated by commas.', True),
        pick('action', 'Action', ['Release', 'Quarantine Again', 'Delete'], 'Delete cannot be undone.', None, True), COMMENT]),
    'start_scan': ('Start Scan', 'Scans files on hosts now.', REMEDIATE, ['POST /ods/entities/scans/v1'], [
        field('hosts', 'Hosts', 'text', 'Hostnames, IP addresses or host IDs, separated by commas. Give these, or Host Groups.'), field('host_groups', 'Host Groups', 'text', 'Names or IDs, separated by commas.'),
        field('file_paths', 'File Paths', 'text', 'What to scan, separated by commas. * stands for any text.', True, placeholder='C:\\Users\\*'), field('exclusions', 'Exclusions', 'text', 'What to leave out, separated by commas.'),
        flag('quarantine', 'Quarantine', 'Quarantine what the prevention level finds.', True), pick('detection_level', 'Detection Level', ['Disabled', 'Cautious', 'Moderate', 'Aggressive', 'Extra Aggressive'], 'How suspicious a file must be to be reported.', 'Moderate'),
        pick('prevention_level', 'Prevention Level', ['Disabled', 'Cautious', 'Moderate', 'Aggressive', 'Extra Aggressive'], 'How suspicious a file must be to be quarantined. Not higher than Detection Level.', 'Moderate'),
        pick('cpu_use', 'CPU Use', ['Up to 1%', 'Up to 25%', 'Up to 50%', 'Up to 75%', 'Up to 100%'], 'How much the scan may use.', 'Up to 25%'),
        field('max_hours', 'Maximum Hours', 'integer', 'Stop the scan after this time. 0: no limit.', value=2), flag('notify_user', 'Notify User', 'Show a message on the host.'), field('description', 'Description', 'text', 'Shown in the console.')],
        [([GROUP_NAMES], 'Host Groups are names')]),
    'get_scan': ('Get Scan', 'Returns the state and findings of a scan, and can wait until it is finished.', INVESTIGATE, ['GET /ods/entities/scans/v1'], [
        field('scan_id', 'Scan ID', 'text', 'The scan_id that Start Scan returned.', True), wait(0, 'How long to wait until the scan is finished.')]),
    'search_vulnerabilities': ('Search Vulnerabilities', 'Returns vulnerabilities by CVE, host, status or severity, with host and remedy. Needs Falcon Exposure Management (Spotlight).', INVESTIGATE, ['GET /spotlight/combined/vulnerabilities/v1'], [
        field('cve_ids', 'CVE IDs', 'text', 'Separated by commas.', placeholder='CVE-2021-44228'), field('host', 'Host', 'text', 'Hostname, IP address or host ID.'),
        picks('status', 'Status', ['Open', 'Closed', 'Reopen', 'Expired'], 'Empty: any.'), picks('severity', 'Severity', ['Low', 'Medium', 'High', 'Critical'], 'Empty: any.'),
        flag('known_exploited', 'Known Exploited Only', 'Only CVEs in the CISA catalog of exploited vulnerabilities.'), FQL, SORT, limit(100, 5000), NEXT]),
    'search_cases': ('Search Cases', 'Finds cases, which have replaced incidents in Falcon.', INVESTIGATE, ['GET /cases/queries/cases/v1', 'POST /cases/entities/cases/v2'], [
        picks('status', 'Status', STATUSES, 'Empty: any.'), pick('minimum_severity', 'Minimum Severity', SEVERITIES, 'This severity and above.'), field('name', 'Name', 'text', '* stands for any text.'),
        field('tags', 'Tags', 'text', 'Tags, separated by commas.'), field('created_after', 'Created After', 'text', AFTER), field('query', 'Contains', 'text', 'A text anywhere in the case.'), FQL, SORT, limit(100, 500), OFFSET]),
    'get_case': ('Get Case', 'Returns one case with its evidence and comments.', INVESTIGATE, ['POST /cases/entities/cases/v2', 'GET /cases/combined/case-comments/v1'], [field('case_id', 'Case ID', 'text', 'ID of the case.', True)]),
    'create_case': ('Create Case', 'Opens a case in Falcon, with alerts as its evidence.', OTHER, ['PUT /cases/entities/cases/v2'], [
        field('name', 'Name', 'text', 'Title of the case.', True), field('description', 'Description', 'textarea', 'What it is about.'),
        pick('severity', 'Severity', SEVERITIES, 'Or a number from 1 to 100.', 'Medium', True), pick('status', 'Status', STATUSES, 'Empty: New.', 'New'),
        field('alert_ids', 'Alert IDs', 'text', 'Composite IDs of alerts to add as evidence, separated by commas, 100 at most.'), user(), field('tags', 'Tags', 'text', 'Tags, separated by commas.')],
        [(['GET /user-management/queries/users/v1'], 'Assign To is given')]),
    'update_case': ('Update Case', 'Changes a case, adds alerts or tags, or comments on it. Falcon has no way to delete a case; close it instead.', OTHER, ['POST /cases/entities/cases/v2', 'PATCH /cases/entities/cases/v2'], [
        field('case_id', 'Case ID', 'text', 'ID of the case.', True), pick('status', 'Status', STATUSES, 'Empty: leave it.'), pick('severity', 'Severity', SEVERITIES, 'Empty: leave it. Or a number from 1 to 100.'),
        field('comment', 'Comment', 'textarea', 'Added to the case.'), field('alert_ids', 'Add Alerts', 'text', 'Composite IDs of alerts to add as evidence, separated by commas.'), user(),
        flag('unassign', 'Unassign', 'Take the owner away.'), field('add_tags', 'Add Tags', 'text', 'Tags, separated by commas.'), field('remove_tags', 'Remove Tags', 'text', 'Tags, separated by commas.'),
        field('name', 'New Name', 'text', 'Empty: leave it.'), field('description', 'New Description', 'textarea', 'Empty: leave it.')], [(['GET /user-management/queries/users/v1'], 'Assign To is given')]),
    'search_events': ('Search Events', 'Runs a query in CrowdStrike Query Language over the raw events (Advanced Event Search, Next-Gen SIEM) and waits for the result.', INVESTIGATE,
                      ['POST /humio/api/v1/repositories/{repository}/queryjobs', 'GET /humio/api/v1/repositories/{repository}/queryjobs/{id}'], [
        field('query', 'Query', 'textarea', 'The query, as in Advanced Event Search.', True, placeholder='#event_simpleName=ProcessRollup2 ComputerName="wks-0142" | head(50)'),
        pick('view', 'Search In', ['All', 'Falcon', 'Third Party', 'IT Automation', 'Forensics'], 'Or the name of another view or repository.', 'All', True),
        field('start', 'Start', 'text', 'A date, or a period such as 24h or 7d. Empty: 1d.', placeholder='1d'), field('end', 'End', 'text', 'A date, a period or now. Empty: now.', placeholder='now'), limit(200, 10000),
        wait(120, 'How long the search may take. After that it is stopped, and what it found so far is returned.')]),
    'list_users': ('List Users', 'Returns the users of this Falcon.', INVESTIGATE, ['GET /user-management/queries/users/v1', 'POST /user-management/entities/users/GET/v1'], [field('email', 'Email', 'text', 'Exactly this address.'), FQL, limit(100, 500), OFFSET]),
    'list_workflows': ('List Workflows', 'Returns the Fusion workflows, with the inputs of those that can be started from here.', INVESTIGATE, [DEFINITIONS], [
        field('name', 'Name', 'text', 'Part of a name with * around it, or a whole name.', placeholder='*notify*'), flag('on_demand_only', 'On Demand Only', 'Only those that can be started from here.'),
        flag('enabled_only', 'Enabled Only', 'Only those that are switched on.'), FQL, limit(100, 500), OFFSET]),
    'start_workflow': ('Start Workflow', 'Starts a Fusion workflow that has an on-demand trigger, and waits for its result.', REMEDIATE, [DEFINITIONS, 'POST %sentities/execute/v1' % WORKFLOWS, RUN], [
        workflow('The workflow to start.'), field('inputs', 'Inputs', 'json', 'The inputs of the workflow as a JSON object. List Workflows shows their names.', placeholder='{"message": "hello"}'),
        field('source_url', 'Source Link', 'text', 'Address of what caused this, such as the alert in FortiSOAR. Kept with the run in Falcon.'),
        field('key', 'Key', 'text', 'Falcon uses it to recognise a repeat, so the same key does not start the workflow twice.'), wait(60, 'How long to wait for the end. 0: do not wait.')]),
    'get_workflow_run': ('Get Workflow Run', 'Returns the status, output and failed actions of a run.', INVESTIGATE, [RUN], [RUN_ID, wait(0, 'How long to wait for the end.')]),
    'list_workflow_runs': ('List Workflow Runs', 'Returns the newest runs. Falcon cannot search runs by status or time, so the newest 2000 at most are read and picked here.', INVESTIGATE, ['GET %scombined/executions/v1' % WORKFLOWS], [
        workflow('Only runs of this workflow.', False), picks('status', 'Status', ['In progress', 'Completed', 'Failed', 'Cancelled'], 'Only runs with this status.'),
        field('started_after', 'Started After', 'text', AFTER, placeholder='24h'), limit(100, 500)], [([DEFINITIONS], 'Workflow is given')]),
    'update_workflow_run': ('Retry or Cancel Workflow Run', 'Retries a failed run from where it stopped, or cancels one that is running.', REMEDIATE, ['POST %sentities/execution-actions/v1' % WORKFLOWS, RUN], [
        RUN_ID, pick('action', 'Action', ['Retry', 'Cancel'], 'What to do.', None, True), wait(60, 'How long to wait for the end.')]),
    'update_workflow': ('Enable or Disable Workflow', 'Switches a Fusion workflow on or off, or stops all of its runs.', CONTAIN, [DEFINITIONS, 'POST %sentities/definition-actions/v1' % WORKFLOWS], [
        field('workflow', 'Workflow', 'text', 'Exact name or ID.', True), pick('action', 'Action', ['Enable', 'Disable', 'Stop All Runs'], 'Disable does not stop runs that have already started.', None, True)]),
    'call_api': ('Call Any Falcon API', 'Makes a call to the Falcon API that has no operation of its own.', OTHER, [], [
        pick('method', 'Method', ['GET', 'POST', 'PATCH', 'PUT', 'DELETE'], 'As in the API reference.', 'GET', True), field('path', 'Path', 'text', 'What follows the server name.', True, placeholder='/devices/queries/devices/v1'),
        field('query', 'Query', 'json', 'Query parameters as a JSON object.'), field('body', 'Body', 'json', 'Body as JSON.')]),
    'get_user_options': ('Get User Options', 'Fills the user lists.', INVESTIGATE, ['GET /user-management/queries/users/v1', 'POST /user-management/entities/users/GET/v1'], []),
    'get_workflow_options': ('Get Workflow Options', 'Fills the workflow lists.', INVESTIGATE, [DEFINITIONS], []),
    'get_host_group_options': ('Get Host Group Options', 'Fills the host group lists.', INVESTIGATE, ['GET /devices/combined/host-groups/v1'], []),
}
HIDDEN = [n for n in OPERATIONS if n.endswith('_options')]
CLOUDS = ['https://api.crowdstrike.com', 'https://api.us-2.crowdstrike.com', 'https://api.us-3.crowdstrike.com', 'https://api.eu-1.crowdstrike.com', 'https://api.laggar.gcw.crowdstrike.com', 'https://api.us-gov-2.crowdstrike.mil', 'Custom URL']
CONFIGURATION = [
    field('cloud', 'Cloud', 'select', 'The Base URL that the Falcon console shows next to a new API client: US-1, US-2, US-3, EU-1, US-GOV-1 or US-GOV-2. Custom URL is for a proxy or a mock server.', True, value=CLOUDS[0],
          options=CLOUDS, onchange={'Custom URL': [field('base_url', 'Base URL', 'text', 'Address in front of /oauth2/token.', True, placeholder='https://falcon.example.com')]}),
    field('client_id', 'Client ID', 'text', 'Falcon console, Support and resources, API clients and keys, Create API client.', True),
    field('client_secret', 'Client Secret', 'password', 'Shown once, when the API client is created.', True),
    field('member_cid', 'Member CID', 'text', 'Only for a parent account of Falcon Flight Control: the CID of the child to work on.'),
    field('verify_ssl', 'Verify SSL', 'checkbox', 'Check the server\'s certificate.', value=True),
]
ALERTING = (ROOT / 'crowdstrike-falcon-v2/playbooks/ingestion_spec.py').exists()


def info():
    operations = [{'operation': n, 'title': o[0], 'description': o[1], 'category': o[2], 'annotation': n, 'enabled': True, 'visible': n not in HIDDEN, 'parameters': o[4],
                   'output_schema': SCHEMAS.get(n, {})} for n, o in OPERATIONS.items()]
    out = {'name': 'crowdstrike-falcon-v2', 'label': 'CrowdStrike Falcon v2', 'version': VERSION,
           'description': 'Works with alerts, hosts, cases, custom indicators, real time response, quarantine, scans, vulnerabilities, Fusion workflows and event search of CrowdStrike Falcon. '
                          'Status: every operation is tested against a mock of the Falcon API. Live-tested on a real Falcon tenant: the searches and look-ups, creating, editing and deleting an indicator, alert tags, containing a host and releasing it, and real time response on a Linux host (commands, your own scripts, triage, live search and clean-up). Fusion workflows are live-tested for reading only. Not live-tested: starting or changing a workflow, real time response on Windows and Mac, scans, cases and quarantined files.',
           'publisher': 'Community', 'cs_approved': False, 'cs_compatible': True, 'category': 'Endpoint Security', 'icon_small_name': 'crowdstrike-falcon-v2_small.png',
           'icon_large_name': 'crowdstrike-falcon-v2_large.png', 'help_online': 'https://developer.crowdstrike.com/api-reference/overview/',
           'configuration': {'fields': CONFIGURATION}, 'operations': operations}
    if ALERTING:
        out.update({'ingestion_supported': True, 'ingestion_modes': ['scheduled'],
                    'ingestion_preferences': {'modules': ['alerts'], 'launch_name': 'Configure CrowdStrike Falcon Alert Ingestion'}})
    return out


def scopes(calls):
    return sorted({SCOPES[c] for c in calls})


def needs(name):
    """The scopes an operation always needs, and [(scope, when)] of those that some inputs add."""
    _, _, _, calls, fields = OPERATIONS[name][:5]
    always = scopes(calls)
    more = [(s, when) for extra, when in (OPERATIONS[name][5] if len(OPERATIONS[name]) > 5 else []) for s in scopes(extra) if s not in always]
    if any(f['name'] in ('host', 'hosts') for f in fields) and SCOPES[NAMES] not in always:
        more.append((SCOPES[NAMES], 'a host is given by name or address'))
    return always, more


def permissions():
    out = ['# Permissions', '', 'API client scopes per operation, the smallest set that works. Source: the scope printed with each call in CrowdStrike\'s API reference',
           '(developer.crowdstrike.com/api-reference). All of them are documented, none is verified by a run with only that scope on a real tenant yet.', '',
           '| Operation | Scopes | Only when | Changes something |', '|---|---|---|---|']
    for name, o in OPERATIONS.items():
        if name in HIDDEN:
            continue
        always, more = needs(name)
        writes = 'depends' if name in ('call_api', 'run_command') else 'yes' if any(c.split()[0] in ('PATCH', 'PUT', 'DELETE') or SCOPES[c].endswith('WRITE') for c in o[3])\
            and name not in ('get_file', 'list_response_files', 'search_events') else 'no'
        out.append('| %s | %s | %s | %s |' % (o[0], '<br>'.join(always) or 'those of the call', '<br>'.join('%s: %s' % m for m in more), writes))
    out += ['', 'Notes:', '',
            '- Search Events needs NGSIEM: WRITE because starting a search is a POST. It does not change data.',
            '- List Response Scripts and Files needs Real time response (admin): WRITE, broader than reading: CrowdStrike has no read scope for it.',
            '- The lists of users and host groups in the playbook editor need User management: READ and Host groups: READ. Without them, type the value.',
            '- The health check needs Alerts: READ or Hosts: READ.', '']
    return '\n'.join(out)


if __name__ == '__main__':
    (ROOT / 'crowdstrike-falcon-v2/info.json').write_text(json.dumps(info(), indent=2) + '\n', encoding='ascii')
    (ROOT / 'docs/permissions.md').write_text(permissions(), encoding='ascii')
    print(len(OPERATIONS) - len(HIDDEN), 'operations')
