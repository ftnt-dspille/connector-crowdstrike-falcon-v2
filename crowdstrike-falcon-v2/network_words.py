"""What a network detection means in plain words, and what to check. Alerts of products such as FortiNDR reach Falcon with a name,
an address and a technique, but without a sentence that says what happened. By words in the name first, then by tactic."""
import re

BY_NAME = [
    (r'web ?shell', 'shows web shell traffic: somebody runs commands on it through a web page',
     'Look for new files on its web server and for programs that server started.'),
    (r'eternalblue|ms17-010', 'sent or received an attack on the Windows weakness MS17-010',
     'Check the patch on both computers, and look for the same alert on others.'),
    (r'beacon', 'keeps contacting the same outside address, as malware often does',
     'Find the program behind the connection. Isolate the device if nobody knows it.'),
    (r'exfiltrat', 'sends data out in a way that is used to steal it', 'Find out what was sent and where, and stop the connection until you know.'),
    (r'executable|script down|download via|framework download', 'fetched a program or script in a way that malware often does',
     'Find the file and who fetched it. Check its hash before anybody runs it.'),
    (r'bittorrent|peer.to.peer', 'uses BitTorrent to share files', 'Ask the owner. It is often against policy, and seldom an attack.'),
    (r'anydesk|netsupport|remote manipulator|teamviewer|remote admin', 'uses a tool that lets somebody control it from elsewhere',
     'Ask the owner and IT whether they installed it. Remove it if not.'),
    (r'\btor\b|psiphon|proxy', 'hides where its traffic goes', 'Ask the owner why, and block the service if there is no good reason.'),
    (r'decoy|deceptor', 'touched a decoy that nobody has a reason to use', 'Treat it as an intruder until the owner can explain it.'),
    (r'impacket|ntlm|smb', 'signs in to or talks to other Windows computers in a way that attack tools do',
     'Check which account it used and which computers it reached.'),
    (r'enumeration|nmap|scan', 'looked for other devices or open ports on the network', 'Check whether it is a known scanner. If not, find the program that did it.'),
    (r'dhcp|rogue', 'joined the network with a name or type that does not belong there', 'Find the device and its owner.'),
    (r'trojan|botnet|malware|check-?in|\bc2\b|\brat\b|njrat|trickbot|emotet', 'shows traffic of known malware',
     'Isolate the device and scan it. Look for the same traffic on others.'),
]
BY_TACTIC = {
    'command and control': ('talks to the outside in a way that attackers use to steer a device', 'Find the program behind the connection.'),
    'lateral movement': ('reaches other computers in a way that attackers use to spread', 'Check which account it used and which computers it reached.'),
    'exfiltration': ('sends data out in a way that is used to steal it', 'Find out what was sent and where.'),
    'discovery': ('looked around on the network', 'Check whether it is a known scanner.'),
    'reconnaissance': ('looked around on the network', 'Check whether it is a known scanner.'),
    'credential access': ('was part of an attempt to get at passwords', 'Check the accounts used on it and change their passwords.'),
    'execution': ('was part of an attempt to run code', 'Look for new programs on it.'),
    'initial access': ('was part of an attempt to get into the network', 'Find the device and its owner.'),
    'defense evasion': ('hides what it does', 'Find the program behind the traffic.'),
}
RARITY = {'very high': 'Very rare here', 'high': 'Rare here', 'medium': 'Seen now and then', 'low': 'Common here', 'very low': 'Very common here',
          'too new to compute': 'Too new to tell'}


def meaning(name, tactic):
    """(what the device did, what to check), or empty texts for a detection that no rule knows."""
    for words, did, check in BY_NAME:
        if re.search(words, str(name).lower()):
            return did, check
    return BY_TACTIC.get(str(tactic).lower(), ('', ''))


def rarity(reasons):
    """Falcon's 'Detection type rarity: Medium (top 52%, last seen 7 days ago)' as 'Seen now and then, last seen 7 days ago'."""
    found = re.search(r'Detection type rarity: ([A-Za-z ]+?)\s*(?:\(([^)]*)\))?(?:;|$)', str(reasons))
    if not found or found.group(1).lower() not in RARITY:
        return ''
    last = re.search(r'last seen (.+? ago)', found.group(2) or '')
    return RARITY[found.group(1).lower()] + (', last seen %s' % last.group(1) if last else '')
