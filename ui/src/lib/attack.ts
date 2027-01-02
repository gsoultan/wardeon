// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

// MITRE ATT&CK for enterprises, version 20.2: its tactics, and the techniques
// of each by their names.
// (c) 2026 The MITRE Corporation. This work is reproduced and distributed
// with the permission of The MITRE Corporation.

import type { Technique } from '../gen/wardeon/v1/detection_pb'
import { count } from './format'

export interface Tactic {
  id: string
  name: string
  /** What MITRE lists under it, by the names. */
  techniques: readonly string[]
}

/** In the order an attack mostly goes. */
export const TACTICS: readonly Tactic[] = [
  { id: 'TA0043', name: 'Reconnaissance', techniques: ['T1595', 'T1592', 'T1589', 'T1590', 'T1591', 'T1598', 'T1682', 'T1597', 'T1596', 'T1593', 'T1681', 'T1594'] },
  { id: 'TA0042', name: 'Resource Development', techniques: ['T1650', 'T1583', 'T1586', 'T1584', 'T1587', 'T1585', 'T1683', 'T1588', 'T1608'] },
  { id: 'TA0001', name: 'Initial Access', techniques: ['T1659', 'T1189', 'T1190', 'T1133', 'T1200', 'T1566', 'T1091', 'T1195', 'T1199', 'T1078', 'T1669'] },
  { id: 'TA0002', name: 'Execution', techniques: ['T1197', 'T1651', 'T1059', 'T1609', 'T1610', 'T1699', 'T1675', 'T1203', 'T1574', 'T1698', 'T1674', 'T1559', 'T1106', 'T1677', 'T1053', 'T1648', 'T1129', 'T1072', 'T1569', 'T1127', 'T1204', 'T1047'] },
  { id: 'TA0003', name: 'Persistence', techniques: ['T1098', 'T1197', 'T1547', 'T1037', 'T1671', 'T1554', 'T1136', 'T1543', 'T1546', 'T1668', 'T1133', 'T1525', 'T1556', 'T1112', 'T1137', 'T1653', 'T1542', 'T1053', 'T1505', 'T1176', 'T1205', 'T1078'] },
  { id: 'TA0004', name: 'Privilege Escalation', techniques: ['T1548', 'T1134', 'T1098', 'T1547', 'T1037', 'T1543', 'T1484', 'T1611', 'T1546', 'T1068', 'T1055', 'T1053', 'T1078'] },
  { id: 'TA0005', name: 'Stealth', techniques: ['T1134', 'T1696', 'T1197', 'T1612', 'T1622', 'T1678', 'T1140', 'T1006', 'T1480', 'T1211', 'T1564', 'T1574', 'T1070', 'T1202', 'T1036', 'T1027', 'T1542', 'T1055', 'T1620', 'T1014', 'T1679', 'T1684', 'T1218', 'T1216', 'T1221', 'T1205', 'T1127', 'T1535', 'T1078', 'T1497', 'T1220'] },
  { id: 'TA0112', name: 'Defense Impairment', techniques: ['T1686', 'T1685', 'T1484', 'T1689', 'T1687', 'T1222', 'T1556', 'T1578', 'T1666', 'T1112', 'T1601', 'T1599', 'T1647', 'T1690', 'T1207', 'T1688', 'T1553', 'T1600'] },
  { id: 'TA0006', name: 'Credential Access', techniques: ['T1557', 'T1110', 'T1555', 'T1212', 'T1187', 'T1606', 'T1056', 'T1556', 'T1111', 'T1621', 'T1040', 'T1003', 'T1528', 'T1697', 'T1649', 'T1558', 'T1539', 'T1552'] },
  { id: 'TA0007', name: 'Discovery', techniques: ['T1087', 'T1010', 'T1217', 'T1580', 'T1538', 'T1526', 'T1619', 'T1613', 'T1622', 'T1652', 'T1482', 'T1083', 'T1615', 'T1680', 'T1654', 'T1046', 'T1135', 'T1040', 'T1201', 'T1120', 'T1069', 'T1057', 'T1012', 'T1018', 'T1518', 'T1082', 'T1614', 'T1016', 'T1049', 'T1033', 'T1007', 'T1124', 'T1673', 'T1497'] },
  { id: 'TA0008', name: 'Lateral Movement', techniques: ['T1210', 'T1534', 'T1570', 'T1563', 'T1021', 'T1091', 'T1072', 'T1080', 'T1550'] },
  { id: 'TA0009', name: 'Collection', techniques: ['T1557', 'T1560', 'T1123', 'T1119', 'T1185', 'T1115', 'T1530', 'T1602', 'T1213', 'T1005', 'T1039', 'T1025', 'T1074', 'T1114', 'T1056', 'T1113', 'T1125'] },
  { id: 'TA0011', name: 'Command and Control', techniques: ['T1071', 'T1092', 'T1659', 'T1132', 'T1001', 'T1568', 'T1573', 'T1008', 'T1665', 'T1105', 'T1104', 'T1095', 'T1571', 'T1572', 'T1090', 'T1219', 'T1205', 'T1102'] },
  { id: 'TA0010', name: 'Exfiltration', techniques: ['T1700', 'T1020', 'T1030', 'T1048', 'T1041', 'T1011', 'T1052', 'T1567', 'T1029', 'T1537'] },
  { id: 'TA0040', name: 'Impact', techniques: ['T1531', 'T1485', 'T1486', 'T1565', 'T1491', 'T1561', 'T1667', 'T1499', 'T1657', 'T1495', 'T1490', 'T1498', 'T1496', 'T1489', 'T1529'] },
]

const NAMES: Readonly<Record<string, string>> = {
  T1001: 'Data Obfuscation',
  T1003: 'OS Credential Dumping',
  T1005: 'Data from Local System',
  T1006: 'Direct Volume Access',
  T1007: 'System Service Discovery',
  T1008: 'Fallback Channels',
  T1010: 'Application Window Discovery',
  T1011: 'Exfiltration Over Other Network Medium',
  T1012: 'Query Registry',
  T1014: 'Rootkit',
  T1016: 'System Network Configuration Discovery',
  T1018: 'Remote System Discovery',
  T1020: 'Automated Exfiltration',
  T1021: 'Remote Services',
  T1025: 'Data from Removable Media',
  T1027: 'Obfuscated Files or Information',
  T1029: 'Scheduled Transfer',
  T1030: 'Data Transfer Size Limits',
  T1033: 'System Owner/User Discovery',
  T1036: 'Masquerading',
  T1037: 'Boot or Logon Initialization Scripts',
  T1039: 'Data from Network Shared Drive',
  T1040: 'Network Sniffing',
  T1041: 'Exfiltration Over C2 Channel',
  T1046: 'Network Service Discovery',
  T1047: 'Windows Management Instrumentation',
  T1048: 'Exfiltration Over Alternative Protocol',
  T1049: 'System Network Connections Discovery',
  T1052: 'Exfiltration Over Physical Medium',
  T1053: 'Scheduled Task/Job',
  T1055: 'Process Injection',
  T1056: 'Input Capture',
  T1057: 'Process Discovery',
  T1059: 'Command and Scripting Interpreter',
  T1068: 'Exploitation for Privilege Escalation',
  T1069: 'Permission Groups Discovery',
  T1070: 'Indicator Removal',
  T1071: 'Application Layer Protocol',
  T1072: 'Software Deployment Tools',
  T1074: 'Data Staged',
  T1078: 'Valid Accounts',
  T1080: 'Taint Shared Content',
  T1082: 'System Information Discovery',
  T1083: 'File and Directory Discovery',
  T1087: 'Account Discovery',
  T1090: 'Proxy',
  T1091: 'Replication Through Removable Media',
  T1092: 'Communication Through Removable Media',
  T1095: 'Non-Application Layer Protocol',
  T1098: 'Account Manipulation',
  T1102: 'Web Service',
  T1104: 'Multi-Stage Channels',
  T1105: 'Ingress Tool Transfer',
  T1106: 'Native API',
  T1110: 'Brute Force',
  T1111: 'Multi-Factor Authentication Interception',
  T1112: 'Modify Registry',
  T1113: 'Screen Capture',
  T1114: 'Email Collection',
  T1115: 'Clipboard Data',
  T1119: 'Automated Collection',
  T1120: 'Peripheral Device Discovery',
  T1123: 'Audio Capture',
  T1124: 'System Time Discovery',
  T1125: 'Video Capture',
  T1127: 'Trusted Developer Utilities Proxy Execution',
  T1129: 'Shared Modules',
  T1132: 'Data Encoding',
  T1133: 'External Remote Services',
  T1134: 'Access Token Manipulation',
  T1135: 'Network Share Discovery',
  T1136: 'Create Account',
  T1137: 'Office Application Startup',
  T1140: 'Deobfuscate/Decode Files or Information',
  T1176: 'Software Extensions',
  T1185: 'Browser Session Hijacking',
  T1187: 'Forced Authentication',
  T1189: 'Drive-by Compromise',
  T1190: 'Exploit Public-Facing Application',
  T1195: 'Supply Chain Compromise',
  T1197: 'BITS Jobs',
  T1199: 'Trusted Relationship',
  T1200: 'Hardware Additions',
  T1201: 'Password Policy Discovery',
  T1202: 'Indirect Command Execution',
  T1203: 'Exploitation for Client Execution',
  T1204: 'User Execution',
  T1205: 'Traffic Signaling',
  T1207: 'Rogue Domain Controller',
  T1210: 'Exploitation of Remote Services',
  T1211: 'Exploitation for Stealth',
  T1212: 'Exploitation for Credential Access',
  T1213: 'Data from Information Repositories',
  T1216: 'System Script Proxy Execution',
  T1217: 'Browser Information Discovery',
  T1218: 'System Binary Proxy Execution',
  T1219: 'Remote Access Tools',
  T1220: 'XSL Script Processing',
  T1221: 'Template Injection',
  T1222: 'File and Directory Permissions Modification',
  T1480: 'Execution Guardrails',
  T1482: 'Domain Trust Discovery',
  T1484: 'Domain or Tenant Policy Modification',
  T1485: 'Data Destruction',
  T1486: 'Data Encrypted for Impact',
  T1489: 'Service Stop',
  T1490: 'Inhibit System Recovery',
  T1491: 'Defacement',
  T1495: 'Firmware Corruption',
  T1496: 'Resource Hijacking',
  T1497: 'Virtualization/Sandbox Evasion',
  T1498: 'Network Denial of Service',
  T1499: 'Endpoint Denial of Service',
  T1505: 'Server Software Component',
  T1518: 'Software Discovery',
  T1525: 'Implant Internal Image',
  T1526: 'Cloud Service Discovery',
  T1528: 'Steal Application Access Token',
  T1529: 'System Shutdown/Reboot',
  T1530: 'Data from Cloud Storage',
  T1531: 'Account Access Removal',
  T1534: 'Internal Spearphishing',
  T1535: 'Unused/Unsupported Cloud Regions',
  T1537: 'Transfer Data to Cloud Account',
  T1538: 'Cloud Service Dashboard',
  T1539: 'Steal Web Session Cookie',
  T1542: 'Pre-OS Boot',
  T1543: 'Create or Modify System Process',
  T1546: 'Event Triggered Execution',
  T1547: 'Boot or Logon Autostart Execution',
  T1548: 'Abuse Elevation Control Mechanism',
  T1550: 'Use Alternate Authentication Material',
  T1552: 'Unsecured Credentials',
  T1553: 'Subvert Trust Controls',
  T1554: 'Compromise Host Software Binary',
  T1555: 'Credentials from Password Stores',
  T1556: 'Modify Authentication Process',
  T1557: 'Adversary-in-the-Middle',
  T1558: 'Steal or Forge Kerberos Tickets',
  T1559: 'Inter-Process Communication',
  T1560: 'Archive Collected Data',
  T1561: 'Disk Wipe',
  T1563: 'Remote Service Session Hijacking',
  T1564: 'Hide Artifacts',
  T1565: 'Data Manipulation',
  T1566: 'Phishing',
  T1567: 'Exfiltration Over Web Service',
  T1568: 'Dynamic Resolution',
  T1569: 'System Services',
  T1570: 'Lateral Tool Transfer',
  T1571: 'Non-Standard Port',
  T1572: 'Protocol Tunneling',
  T1573: 'Encrypted Channel',
  T1574: 'Hijack Execution Flow',
  T1578: 'Modify Cloud Compute Infrastructure',
  T1580: 'Cloud Infrastructure Discovery',
  T1583: 'Acquire Infrastructure',
  T1584: 'Compromise Infrastructure',
  T1585: 'Establish Accounts',
  T1586: 'Compromise Accounts',
  T1587: 'Develop Capabilities',
  T1588: 'Obtain Capabilities',
  T1589: 'Gather Victim Identity Information',
  T1590: 'Gather Victim Network Information',
  T1591: 'Gather Victim Org Information',
  T1592: 'Gather Victim Host Information',
  T1593: 'Search Open Websites/Domains',
  T1594: 'Search Victim-Owned Websites',
  T1595: 'Active Scanning',
  T1596: 'Search Open Technical Databases',
  T1597: 'Search Closed Sources',
  T1598: 'Phishing for Information',
  T1599: 'Network Boundary Bridging',
  T1600: 'Weaken Encryption',
  T1601: 'Modify System Image',
  T1602: 'Data from Configuration Repository',
  T1606: 'Forge Web Credentials',
  T1608: 'Stage Capabilities',
  T1609: 'Container Administration Command',
  T1610: 'Deploy Container',
  T1611: 'Escape to Host',
  T1612: 'Build Image on Host',
  T1613: 'Container and Resource Discovery',
  T1614: 'System Location Discovery',
  T1615: 'Group Policy Discovery',
  T1619: 'Cloud Storage Object Discovery',
  T1620: 'Reflective Code Loading',
  T1621: 'Multi-Factor Authentication Request Generation',
  T1622: 'Debugger Evasion',
  T1647: 'Plist File Modification',
  T1648: 'Serverless Execution',
  T1649: 'Steal or Forge Authentication Certificates',
  T1650: 'Acquire Access',
  T1651: 'Cloud Administration Command',
  T1652: 'Device Driver Discovery',
  T1653: 'Power Settings',
  T1654: 'Log Enumeration',
  T1657: 'Financial Theft',
  T1659: 'Content Injection',
  T1665: 'Hide Infrastructure',
  T1666: 'Modify Cloud Resource Hierarchy',
  T1667: 'Email Bombing',
  T1668: 'Exclusive Control',
  T1669: 'Wi-Fi Networks',
  T1671: 'Cloud Application Integration',
  T1673: 'Virtual Machine Discovery',
  T1674: 'Input Injection',
  T1675: 'ESXi Administration Command',
  T1677: 'Poisoned Pipeline Execution',
  T1678: 'Delay Execution',
  T1679: 'Selective Exclusion',
  T1680: 'Local Storage Discovery',
  T1681: 'Search Threat Vendor Data',
  T1682: 'Query Public AI Services',
  T1683: 'Generate Content',
  T1684: 'Social Engineering',
  T1685: 'Disable or Modify Tools',
  T1686: 'Disable or Modify System Firewall',
  T1687: 'Exploitation for Defense Impairment',
  T1688: 'Safe Mode Boot',
  T1689: 'Downgrade Attack',
  T1690: 'Prevent Command History Logging',
  T1696: 'Anti-Automation Evasion',
  T1697: 'Steal Application Specific Passwords',
  T1698: 'Indirect Prompt Injection',
  T1699: 'Direct Prompt Injection',
  T1700: 'AI-Enabled Exfiltration',
}

/** The technique that one such as T1110.001 is a part of. */
export function wholeOf(id: string): string {
  return id.split('.', 1)[0] ?? id
}

/** What MITRE calls a technique, or the one it is a part of; empty if this console does not know it. */
export function nameOf(id: string): string {
  const whole = wholeOf(id)
  return Object.hasOwn(NAMES, whole) ? (NAMES[whole] ?? '') : ''
}

/** Its id and its name. */
export function titleOf(id: string): string {
  const name = nameOf(id)
  return name === '' ? id : `${id} ${name}`
}

/** What MITRE says of it. */
export function pageOf(id: string): string {
  return `https://attack.mitre.org/techniques/${id.replace('.', '/')}/`
}

/** Whether `text` is the id of a technique, such as T1110 or T1110.001. */
export function isTechnique(text: string): boolean {
  return /^T\d{4}(\.\d{3})?$/i.test(text)
}

/** A technique in the address, if it is one. */
export function techniqueOf(value: unknown): { technique?: string } {
  return typeof value === 'string' && isTechnique(value) ? { technique: value.toUpperCase() } : {}
}

/** Which techniques the map shows. */
export type Only = 'all' | 'watched' | 'blind' | 'seen'

/** One technique on the map. */
export interface Cell {
  id: string
  /** What the hub says of it; nothing if no rule names it. */
  found: Technique | undefined
}

export interface Column {
  id: string
  name: string
  cells: Cell[]
}

const KEEPS: Record<Only, (t: Technique | undefined) => boolean> = {
  all: () => true,
  watched: (t) => (t?.running ?? 0) > 0,
  blind: (t) => (t?.running ?? 0) === 0,
  seen: (t) => (t?.alerts ?? 0) > 0,
}

/** The map: a column for each tactic, and one for what rules name that ATT&CK does not list. */
export function columns(found: readonly Technique[], only: Only): Column[] {
  const by = new Map(found.map((t) => [t.id, t]))
  const strange = found.filter((t) => !t.id.includes('.') && nameOf(t.id) === '').map((t) => t.id)
  const all = [...TACTICS, { id: 'other', name: 'Not in this ATT&CK', techniques: strange }]
  return all
    .map(({ id, name, techniques }) => ({ id, name, cells: techniques.map((t) => ({ id: t, found: by.get(t) })).filter((c) => KEEPS[only](c.found)) }))
    .filter((c) => c.cells.length > 0)
}

/** How many of the techniques of ATT&CK a rule that runs looks for, and how many there are. */
export function covered(found: readonly Technique[]): [watched: number, all: number] {
  return [found.filter((t) => t.running > 0 && !t.id.includes('.') && nameOf(t.id) !== '').length, Object.keys(NAMES).length]
}

/** The parts of a technique that rules name. */
export function partsOf(found: readonly Technique[], id: string): Technique[] {
  return found.filter((t) => t.id.startsWith(`${id}.`))
}

/** How many rules look for it. */
export function watching(t: Technique | undefined): string {
  const [running, idle] = [t?.running ?? 0, t?.idle ?? 0]
  if (running === 0) return idle === 0 ? 'no rule' : `${count(idle, 'rule')}, not running`
  return idle === 0 ? count(running, 'rule') : `${count(running, 'rule')}, ${idle} more not running`
}
