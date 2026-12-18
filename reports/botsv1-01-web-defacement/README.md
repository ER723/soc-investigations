# Investigation 02: Web defacement (Splunk BOTS v1, scenario 1)

| Field | Value |
|---|---|
| Analyst | Anggasukmana Adisastra |
| Dataset | Splunk BOTS v1 (attack-only data), index botsv1 |
| Tools | Splunk Enterprise, VirusTotal, AlienVault OTX, WhoisFreaks |
| Result | 19 of 19 questions answered; all compared with the official answers afterwards and matched |

## Summary

Po1s0n1vy scanned the Wayne Enterprises web server (imreallynotbatman.com, Joomla) from 40.80.148.42 using Acunetix, brute-forced the admin login from 23.22.63.114, logged in as admin with the password batman from the scanner IP (40.80.148.42), 92 seconds after the brute-force run had tried it (two IPs, probably one actor using two hosts; this is inference), uploaded code through the Joomla installer, introduced an executable (3791.exe), and had the server fetch the defacement image from 23.22.63.114, an address linked to the look-alike domains. The group's pre-staged look-alike domains and malware samples were traced through passive DNS, WHOIS and VirusTotal. Questions 111-113 use external sources, not Splunk.

## Timeline (UTC)

| Time | Event |
|---|---|
| 2016-08-09 00:08 | Six look-alike domains registered (one day before the attack) |
| 2016-08-10 21:45:21 | First brute-force POST (12345678) from 23.22.63.114 |
| 2016-08-10 21:46:33 | Brute-force run tries batman |
| 2016-08-10 21:48:05 | Admin login with batman from 40.80.148.42 |
| 2016-08-10 21:50:31 | Code uploaded through the Joomla extension installer |
| 2016-08-10 21:51 | File-manager (com_extplorer) requests |
| 2016-08-10 21:52:45-47 | 3791.exe appears in FortiGate and Suricata records (Suricata: 40.80.148.42 to the web server) |
| 2016-08-10 21:56:18 | Sysmon: php-cgi.exe starts cmd.exe, which starts 3791.exe from the Joomla web directory (a network-connection event mentioning 3791.exe follows at 21:56:19; 3791.exe later spawns cmd.exe at 21:58:23 and 22:08:13) |
| 2016-08-10 22:06:21 and 22:13:46 | The web server fetches the defacement image from prankglassinebracket.jumpingcrab.com:1337 (23.22.63.114) |

## Findings by question

| Q | Stage | Answer | ATT&CK |
|---|---|---|---|
| 101 | Reconnaissance | 40.80.148.42 | T1595.002 |
| 102 | Reconnaissance | Acunetix | T1595.002 |
| 103 | Reconnaissance | joomla | T1595.002, T1592.002 |
| 104 | Impact | poisonivy-is-coming-for-you-batman.jpeg | T1491.002 |
| 105 | Command and Control | prankglassinebracket.jumpingcrab.com | T1568 |
| 106 | Resource Development | 23.22.63.114 | T1583.001 |
| 107 | Resource Development | lillian.rose@po1s0n1vy.com | T1583.001 |
| 108 | Credential Access | 23.22.63.114 | T1110.001 |
| 109 | Command and Control | 3791.exe | T1105 |
| 110 | Command and Control | AAE3F5A29935E6ABCC2C2754D12A9AF0 | T1105 |
| 111 | Initial Access | 9709473ab351... | T1566.001 |
| 112 | Resource Development | hex string, see research notes | T1587.001 |
| 113 | Resource Development | two hex codes, see notes | T1583.001 |
| 114 | Credential Access | 12345678 | T1110.001 |
| 115 | Credential Access | yellow | T1110.001 |
| 116 | Credential Access | batman | T1110.001, T1078 |
| 117 | Credential Access | 6 | T1110.001 |
| 118 | Credential Access | 92.17 | T1110.001, T1078 |
| 119 | Credential Access | 412 | T1110.001 |

### Q101

- **Answer:** 40.80.148.42
- **Stage / ATT&CK:** Reconnaissance; T1595.002
- **What the evidence showed:** 40.80.148.42 sent 17,483 of the 22,200 stream:http events, touching 1,871 distinct paths with 50 user agents and methods including CONNECT, OPTIONS, PROPFIND and TRACE: scanner behaviour. The only other IP in the traffic, 23.22.63.114, sent 1,235 events to a single path with one user agent, a different pattern (see Q108).
- **Search: which IPs talk to the site**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com | stats count by src_ip | sort - count | head 10`
  - Result: 2 result rows from 22200 events scanned

  | src_ip | count |
  | --- | --- |
  | 40.80.148.42 | 17483 |
  | 23.22.63.114 | 1235 |

- **Search: behavior of each candidate IP**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com | stats count dc(uri_path) as distinct_paths dc(http_user_agent) as distinct_agents values(http_method) as methods min(_time) as first max(_time) as last by src_ip | convert ctime(first) ctime(last)`
  - Result: 2 result rows from 22200 events scanned

  | src_ip | count | distinct_paths | distinct_agents | methods | first | last |
  | --- | --- | --- | --- | --- | --- | --- |
  | 23.22.63.114 | 1235 | 1 | 1 | GET POST | 08/10/2016 21:45:09.983496 | 08/10/2016 21:46:53.591970 |
  | 40.80.148.42 | 17483 | 1871 | 50 | CONNECT GET OPTIONS POST PROPFIND TRACE | 08/10/2016 21:36:45.624893 | 08/10/2016 22:22:27.614541 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com src_ip=40.80.148.42 | stats count dc(uri_path) as distinct_paths dc(http_user_agent) as distinct_agents`
  - Result: 1 result rows from 17483 events scanned
  - Meaning: 1871 distinct paths, 50 agents, probing methods (OPTIONS PROPFIND TRACE CONNECT) = scanner behavior

  | count | distinct_paths | distinct_agents |
  | --- | --- | --- |
  | 17483 | 1871 | 50 |


### Q102

- **Answer:** Acunetix
- **Stage / ATT&CK:** Reconnaissance; T1595.002
- **What the evidence showed:** 1,167 events from 40.80.148.42 contain the string acunetix_wvs_security_test, and the user-agent list includes test payloads such as print(md5(acunetix_wvs_security_test)). That string marks the Acunetix web vulnerability scanner; Acunetix was the company in 2016 and is now Invicti.
- **Search: user agents from the scanner IP**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com src_ip=40.80.148.42 | stats count by http_user_agent | sort - count | head 20`
  - Result: 20 result rows from 17483 events scanned

  | http_user_agent | count |
  | --- | --- |
  | Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.21 (KHTML, like Gecko) Chrom... | 17364 |
  | Mozilla/5.0 (Windows NT 6.1; WOW64; Trident/7.0; rv:11.0) like Gecko | 61 |
  | `!(()&&!\|*\|*\|` | 1 |
  | ";print(md5(acunetix_wvs_security_test));$a=" | 1 |
  | $(nslookup 0GIaVBMt) | 1 |
  | ${10000071+9999854} | 1 |

  (first 6 of 20 rows shown)

- **Search: confirm the scanner marker**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http src_ip=40.80.148.42 "acunetix_wvs_security_test" | stats count`
  - Result: 1 result rows from 1167 events scanned

  | count |
  | --- |
  | 1167 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http src_ip=40.80.148.42 *acunetix* | stats count`
  - Result: 1 result rows from 17469 events scanned
  - Meaning: scanner marker acunetix_wvs_security_test appears in injected user-agent strings; product is now sold as Invicti Web + API

  | count |
  | --- |
  | 17469 |


### Q103

- **Answer:** joomla
- **Stage / ATT&CK:** Reconnaissance; T1595.002, T1592.002
- **What the evidence showed:** Most-requested paths (/joomla/...) identify the CMS.
- **Search: most requested paths**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com | stats count by uri_path | sort - count | head 30`
  - Result: 30 result rows from 22200 events scanned

  | uri_path | count |
  | --- | --- |
  | /joomla/index.php/component/search/ | 13415 |
  | /joomla/administrator/index.php | 1257 |
  | /joomla/index.php | 790 |
  | / | 526 |
  | /joomla/index.php/component/mailto/ | 494 |
  | /windows/win.ini | 75 |

  (first 6 of 30 rows shown)

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com | stats count by uri_path | sort - count | head 5`
  - Result: 5 result rows from 22200 events scanned
  - Meaning: paths like /administrator/index.php and /templates/protostar identify it

  | uri_path | count |
  | --- | --- |
  | /joomla/index.php/component/search/ | 13415 |
  | /joomla/administrator/index.php | 1257 |
  | /joomla/index.php | 790 |
  | / | 526 |
  | /joomla/index.php/component/mailto/ | 494 |


### Q104

- **Answer:** poisonivy-is-coming-for-you-batman.jpeg
- **Stage / ATT&CK:** Impact; T1491.002
- **What the evidence showed:** stream:http shows the web server 192.168.250.70 received 19,802 of the 22,200 events and made only 7 HTTP requests itself. Two were GETs to 23.22.63.114 for /poisonivy-is-coming-for-you-batman.jpeg; the other five went to 108.161.187.134 for paths that look like Joomla update checks (list.xml, com_joomlaupdate.xml). The image is the only outbound fetch not tied to Joomla updates.
- **Search: which sourcetypes mention the site**
  - Query: `index=botsv1 earliest=0 imreallynotbatman.com | stats count by sourcetype | sort - count`
  - Result: 4 result rows from 78683 events scanned

  | sourcetype | count |
  | --- | --- |
  | suricata | 30625 |
  | stream:http | 22200 |
  | fgt_utm | 13918 |
  | iis | 11940 |

- **Search: which IP is the site's server**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com | stats count by dest_ip | sort - count | head 5`
  - Result: 2 result rows from 22200 events scanned

  | dest_ip | count |
  | --- | --- |
  | 192.168.250.70 | 19802 |
  | 192.168.250.40 | 1 |

- **Search: requests made by the server itself**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http src_ip=192.168.250.70 | stats count by dest_ip, http_method, uri_path | sort - count | head 20`
  - Result: 4 result rows from 7 events scanned

  | dest_ip | http_method | uri_path | count |
  | --- | --- | --- | --- |
  | 108.161.187.134 | GET | /core/list.xml | 2 |
  | 108.161.187.134 | GET | /jed/list.xml | 2 |
  | 23.22.63.114 | GET | /poisonivy-is-coming-for-you-batman.jpeg | 2 |
  | 108.161.187.134 | GET | /core/extensions/com_joomlaupdate.xml | 1 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 */poisonivy-is-coming-for-you-batman.jpeg* | stats count by sourcetype, src_ip, dest_ip`
  - Result: 3 result rows from 10 events scanned
  - Meaning: the web server fetched this image from 23.22.63.114; seen in stream:http and suricata

  | sourcetype | src_ip | dest_ip | count |
  | --- | --- | --- | --- |
  | stream:http | 192.168.250.70 | 23.22.63.114 | 2 |
  | suricata | 192.168.250.70 | 23.22.63.114 | 3 |
  | suricata | 23.22.63.114 | 192.168.250.70 | 1 |


### Q105

- **Answer:** prankglassinebracket.jumpingcrab.com
- **Stage / ATT&CK:** Command and Control; T1568
- **What the evidence showed:** The web server (192.168.250.70) sent two GETs to 23.22.63.114 for the defacement image, at 22:06:21.569 and 22:13:46.915 UTC. The host (site) field on both requests is prankglassinebracket.jumpingcrab.com:1337, so that FQDN (port omitted) is the name the server used to fetch the image.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http src_ip=192.168.250.70 dest_ip=23.22.63.114 | stats count by dest_ip, uri_path, http_method`
  - Result: 1 result rows from 2 events scanned
  - Meaning: Host header the web server used to reach 23.22.63.114 (port 1337 left out)

  | dest_ip | uri_path | http_method | count |
  | --- | --- | --- | --- |
  | 23.22.63.114 | /poisonivy-is-coming-for-you-batman.jpeg | GET | 2 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http src_ip=192.168.250.70 dest_ip=23.22.63.114 | table _time dest_ip site uri_path`
  - Result: 2 result rows from 2 events scanned
  - Meaning: Host header (site field) on the server's two requests to 23.22.63.114

  | _time | dest_ip | site | uri_path |
  | --- | --- | --- | --- |
  | 2016-08-10T22:13:46.915+00:00 | 23.22.63.114 | prankglassinebracket.jumpingcrab.com:1337 | /poisonivy-is-coming-for-you-batman.jpeg |
  | 2016-08-10T22:06:21.569+00:00 | 23.22.63.114 | prankglassinebracket.jumpingcrab.com:1337 | /poisonivy-is-coming-for-you-batman.jpeg |


### Q106

- **Answer:** 23.22.63.114
- **Stage / ATT&CK:** Resource Development; T1583.001
- **What the evidence showed:** Splunk shows the web server fetched the defacement image from this IP (Q104). Outside Splunk, VirusTotal passive DNS lists the look-alike Wayne domains and po1s0n1vy.com as resolving to it; those records first appear in 2018, after the 2016 attack, so they link the infrastructure but do not date it.
- Found outside Splunk (VirusTotal, OTX, WHOIS sources; see research notes below). The Splunk search below only records the answer in the report.
- **Search: supporting search**
  - Query: `| makeresults | eval source="VirusTotal passive DNS, OSINT"`
  - Result: 1 result rows from 0 events scanned
  - Meaning: look-alike Wayne domains and po1s0n1vy.com resolve to this IP in VirusTotal passive DNS (first date seen 2018, so later than the 2016 attack); same IP as the server fetched from in Q104

### Q107

- **Answer:** lillian.rose@po1s0n1vy.com
- **Stage / ATT&CK:** Resource Development; T1583.001
- **What the evidence showed:** Neither the email nor the group domain appears in the Splunk data (both searches returned 0 events), so this answer comes from outside Splunk: it is the WHOIS contact on the look-alike domains in OTX. WhoisFreaks shows the variant lillian@po1s0n1vy.com for waynecorinc.com, the same person and domain.
- **Search: does the group domain or an email appear in Splunk**
  - Query: `index=botsv1 earliest=0 *lillian* | stats count by sourcetype, src_ip, dest_ip`
  - Result: 0 result rows from 0 events scanned
- **Search: does the group domain or an email appear in Splunk**
  - Query: `index=botsv1 earliest=0 *po1s0n1vy* | stats count by sourcetype, src_ip, dest_ip`
  - Result: 0 result rows from 0 events scanned
- **Search: supporting search**
  - Query: `| makeresults | eval source="OSINT: OTX, WhoisFreaks, VirusTotal"`
  - Result: 1 result rows from 0 events scanned
  - Meaning: 2016 WHOIS record (AlienVault OTX) with registrant Lillian Rose, Toxicodendron Inc; WhoisFreaks shows lillian@po1s0n1vy.com as an alternate spelling; no mention in Splunk; recent records belong to later owners

### Q108

- **Answer:** 23.22.63.114
- **Stage / ATT&CK:** Credential Access; T1110.001
- **What the evidence showed:** Source of the login POST flood against the Joomla admin page (412 attempts).
- **Search: who is sending login POSTs to the admin page**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com http_method=POST uri_path="/joomla/administrator/index.php" | stats count min(_time) as first max(_time) as last by src_ip | convert ctime(first) ctime(last)`
  - Result: 2 result rows from 426 events scanned

  | src_ip | count | first | last |
  | --- | --- | --- | --- |
  | 23.22.63.114 | 412 | 08/10/2016 21:45:21.226439 | 08/10/2016 21:46:51.394940 |
  | 40.80.148.42 | 14 | 08/10/2016 21:48:05.858372 | 08/10/2016 22:21:11.000931 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com src_ip=23.22.63.114 http_method=POST | stats count`
  - Result: 1 result rows from 412 events scanned
  - Meaning: 412 login POSTs in about 90 seconds to the Joomla admin login, with a different password each time (form_data passwd=...), vs 14 POSTs over 33 minutes from the scanner IP

  | count |
  | --- |
  | 412 |

- **Search: what do the login POST bodies contain**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com src_ip=23.22.63.114 http_method=POST | table _time src_ip form_data | head 5`
  - Result: 5 result rows from 412 events scanned

  | _time | src_ip | form_data |
  | --- | --- | --- |
  | 2016-08-10T21:45:47.348+00:00 | 23.22.63.114 | username=admin&task=login&return=aW5kZXgucGhw&option=com_login&passwd=purple&093... |
  | 2016-08-10T21:45:47.346+00:00 | 23.22.63.114 | username=admin&task=login&return=aW5kZXgucGhw&option=com_login&passwd=guitar&764... |
  | 2016-08-10T21:45:47.258+00:00 | 23.22.63.114 | username=admin&task=login&return=aW5kZXgucGhw&option=com_login&passwd=bailey&55f... |
  | 2016-08-10T21:45:47.158+00:00 | 23.22.63.114 | username=admin&task=login&return=aW5kZXgucGhw&option=com_login&passwd=tigers&2e3... |
  | 2016-08-10T21:45:47.160+00:00 | 23.22.63.114 | username=admin&task=login&return=aW5kZXgucGhw&option=com_login&passwd=morgan&41f... |


### Q109

- **Answer:** 3791.exe
- **Stage / ATT&CK:** Command and Control; T1105
- **What the evidence showed:** Suricata logged one HTTP event mentioning 3791.exe from 40.80.148.42 to the web server at 21:52:47 UTC, and FortiGate logged an event at 21:52:45 carrying a SHA-256 (ec78c938...) for the file, just after the file-manager requests (21:51-21:52). Sysmon process-creation events then show php-cgi.exe (the web server's PHP handler) starting cmd.exe /c "3791.exe 2>&1" at 21:56:18 UTC, which started C:\inetpub\wwwroot\joomla\3791.exe, so the file sat in the Joomla web root and was run through PHP. At 21:58:23 and 22:08:13 3791.exe was the parent of a new cmd.exe, meaning the executable spawned a command shell. This is consistent with the file giving an attacker a shell, but these events do not show what was typed or how the file reached the web root.
- **Search: where do executables appear**
  - Query: `index=botsv1 earliest=0 imreallynotbatman.com *.exe | stats count by sourcetype, src_ip, dest_ip, http_method`
  - Result: 2 result rows from 86 events scanned

  | sourcetype | src_ip | dest_ip | http_method | count |
  | --- | --- | --- | --- | --- |
  | stream:http | 40.80.148.42 | 192.168.250.70 | GET | 13 |
  | stream:http | 40.80.148.42 | 192.168.250.70 | POST | 1 |

- **Search: look at the executable events**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http src_ip=40.80.148.42 *.exe | sort _time | table _time http_method uri_path uri_query http_content_type form_data`
  - Result: 14 result rows from 14 events scanned

  | _time | http_method | uri_path | uri_query | http_content_type | form_data |
  | --- | --- | --- | --- | --- | --- |
  | 2016-08-10T21:36:53.296+00:00 | GET | /cgi-bin/le_check_v3.exe |  | text/html |  |
  | 2016-08-10T21:36:58.846+00:00 | POST | /_vti_bin/shtml.exe | _vti_rpc | text/html | method=open service:3.0.2.1105&service_name=/ |
  | 2016-08-10T21:36:59.510+00:00 | GET | /ZAk5LbgaGf.exe |  | text/html |  |
  | 2016-08-10T21:37:01.592+00:00 | GET | /scripts/..%E0%80%AF../..%E0%80%AF../..%E0%80%AF../winnt/system32/cmd.exe | /c dir | text/html | /c dir |
  | 2016-08-10T21:37:01.716+00:00 | GET | /samples/..%E0%80%AF../..%E0%80%AF../..%E0%80%AF../winnt/system32/cmd.exe | /c dir | text/html | /c dir |
  | 2016-08-10T21:37:01.817+00:00 | GET | /vti_bin/..%E0%80%AF../..%E0%80%AF../..%E0%80%AF../winnt/system32/cmd.exe | /c dir | text/html | /c dir |

  (first 6 of 14 rows shown)

- **Search: multipart POSTs, possible file uploads**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com http_method=POST http_content_type=multipart* | sort _time | table _time src_ip uri_path http_content_type form_data`
  - Result: 0 result rows from 0 events scanned
- **Search: which pages receive POSTs**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com http_method=POST | stats count min(_time) as first by src_ip, uri_path | convert ctime(first) | sort first`
  - Result: 66 result rows from 14238 events scanned

  | src_ip | uri_path | count | first |
  | --- | --- | --- | --- |
  | 40.80.148.42 | /console/j_security_check | 1 | 08/10/2016 21:36:55.578376 |
  | 40.80.148.42 | /_vti_bin/shtml.exe | 1 | 08/10/2016 21:36:58.846729 |
  | 40.80.148.42 | /_vti_bin/_vti_aut/author.dll | 1 | 08/10/2016 21:36:59.060361 |
  | 40.80.148.42 | / | 7 | 08/10/2016 21:37:08.897914 |
  | 40.80.148.42 | /mt/mt-upgrade.cgi | 1 | 08/10/2016 21:37:14.501801 |
  | 40.80.148.42 | /cgi/mt/mt-upgrade.cgi | 1 | 08/10/2016 21:37:14.624597 |

  (first 6 of 66 rows shown)

- **Search: raw POSTs mentioning filename=**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com http_method=POST *filename=* | table _time src_ip uri_path`
  - Result: 0 result rows from 0 events scanned
- **Search: POSTs to the admin page after the brute force**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com src_ip=40.80.148.42 http_method=POST uri_path="/joomla/administrator/index.php" | sort _time | table _time form_data http_content_type`
  - Result: 14 result rows from 14 events scanned

  | _time | form_data | http_content_type |
  | --- | --- | --- |
  | 2016-08-10T21:48:05.858+00:00 | username=admin&passwd=batman&option=com_login&task=login&return=aW5kZXgucGhw&e5e... | text/html; charset=UTF-8 |
  | 2016-08-10T21:50:31.324+00:00 | install_package=%3C%3Fphp%0D%0A%24d%3D'%24kh%3D%225%7C3481%225%7C%3B%24kf%3D5%7C... | text/html; charset=UTF-8 |
  | 2016-08-10T21:51:36.472+00:00 | action=chdir_event&dir=&option=com_extplorer | application/x-javascript |
  | 2016-08-10T21:51:36.474+00:00 | start=0&limit=150&dir=&option=com_extplorer&action=getdircontents&sendWhat=both | application/x-javascript |
  | 2016-08-10T21:51:36.526+00:00 | option=com_extplorer&action=getdircontents&dir=&sendWhat=dirs&node=ext_root | application/x-javascript |
  | 2016-08-10T21:52:23.945+00:00 | action=chdir_event&dir=/joomla&option=com_extplorer | application/x-javascript |

  (first 6 of 14 rows shown)

- **Search: executables mentioned with the attacker IP, any source**
  - Query: `index=botsv1 earliest=0 40.80.148.42 *.exe | stats count by sourcetype`
  - Result: 4 result rows from 100 events scanned

  | sourcetype | count |
  | --- | --- |
  | fgt_utm | 15 |
  | iis | 14 |
  | stream:http | 16 |
  | suricata | 55 |

- **Search: Joomla extension-installer upload at 21:50:31**
  - Query: `index=botsv1 earliest=0 sourcetype=stream:http imreallynotbatman.com src_ip=40.80.148.42 http_method=POST uri_path="/joomla/administrator/index.php" form_data=*install.install* | rex field=form_data "task=(?<task>[^&]+)" | rex field=form_data "installtype=(?<installtype>[^&]+)" | rex field=form_data "install_directory=(?<install_dir>[^&]+)" | eval install_dir=urldecode(install_dir) | table _time src_ip dest_ip uri_path task installtype install_dir`
  - Result: 1 result rows from 1 events scanned
  - Meaning: PHP code (obfuscated) sent through the installer into the site's tmp folder after the admin login; not an executable, no file name in the request; seen in stream:http only

  | _time | src_ip | dest_ip | uri_path | task | installtype | install_dir |
  | --- | --- | --- | --- | --- | --- | --- |
  | 2016-08-10T21:50:31.324+00:00 | 40.80.148.42 | 192.168.250.70 | /joomla/administrator/index.php | install.install | upload | `C:\inetpub\wwwroot\joomla/tmp` |

- **Search: suricata events mentioning .exe and the attacker IP**
  - Query: `index=botsv1 earliest=0 sourcetype=suricata 40.80.148.42 *.exe | stats count by alert.signature`
  - Result: 3 result rows from 55 events scanned

  | alert.signature | count |
  | --- | --- |
  | ET WEB_SERVER /system32/ in Uri - Possible Protected Directory Access Attempt | 10 |
  | ET WEB_SERVER cmd.exe In URI - Possible Command Execution Attempt | 10 |
  | GPL EXPLOIT unicode directory traversal attempt | 5 |

- **Search: suricata non-alert events with .exe**
  - Query: `index=botsv1 earliest=0 sourcetype=suricata 40.80.148.42 *.exe NOT alert.signature=* | stats count by event_type`
  - Result: 2 result rows from 30 events scanned

  | event_type | count |
  | --- | --- |
  | fileinfo | 16 |
  | http | 14 |

- **Search: fortigate events with .exe**
  - Query: `index=botsv1 earliest=0 sourcetype=fgt_utm 40.80.148.42 *.exe | head 5`
  - Result: 5 result rows from 5 events scanned
- **Search: where else does this file appear**
  - Query: `index=botsv1 earliest=0 *3791.exe* | stats count by sourcetype, src_ip, dest_ip`
  - Result: 1 result rows from 76 events scanned

  | sourcetype | src_ip | dest_ip | count |
  | --- | --- | --- | --- |
  | suricata | 40.80.148.42 | 192.168.250.70 | 1 |

- **Search: the suricata event for this file**
  - Query: `index=botsv1 earliest=0 sourcetype=suricata *3791.exe* | head 3`
  - Result: 1 result rows from 1 events scanned
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 *3791.exe* | eval src=coalesce(src_ip, srcip), dst=coalesce(dest_ip, dstip) | stats count by sourcetype, src, dst`
  - Result: 2 result rows from 76 events scanned
  - Meaning: fgt_utm and suricata both log this file from 40.80.148.42 to 192.168.250.70 within 2 seconds at 21:52:45-47 UTC; FortiGate flagged it as a virus but action=monitored (not blocked)

  | sourcetype | src | dst | count |
  | --- | --- | --- | --- |
  | fgt_utm | 40.80.148.42 | 192.168.250.70 | 1 |
  | suricata | 40.80.148.42 | 192.168.250.70 | 1 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" 3791.exe | rex field=_raw "<EventID>(?<eid>\d+)</EventID>" | stats count min(_time) AS first max(_time) AS last by eid | convert ctime(first) ctime(last)`
  - Result: 4 result rows from 69 events scanned
  - Meaning: Sysmon event types and times for 3791.exe on the Windows host

  | eid | count | first | last |
  | --- | --- | --- | --- |
  | 1 | 5 | 08/10/2016 21:56:18 | 08/10/2016 22:08:13 |
  | 3 | 1 | 08/10/2016 21:56:19 | 08/10/2016 21:56:19 |
  | 5 | 1 | 08/10/2016 22:21:58 | 08/10/2016 22:21:58 |
  | 7 | 62 | 08/10/2016 21:56:18 | 08/10/2016 22:08:13 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" 3791.exe | rex field=_raw "<EventID>(?<eid>\d+)</EventID>" | where eid=1 | rex field=_raw "Name=.Image.>(?<image>[^<]+)<" | rex field=_raw "Name=.ParentImage.>(?<parent>[^<]+)<" | rex field=_raw "Name=.CommandLine.>(?<cmd>[^<]+)<" | sort 0 _time | table _time image parent cmd`
  - Result: 5 result rows from 5 events scanned
  - Meaning: the five Sysmon process-creation events that mention 3791.exe: image, parent and command line

  | _time | image | parent | cmd |
  | --- | --- | --- | --- |
  | 2016-08-10T21:56:18.000+00:00 | `C:\inetpub\wwwroot\joomla\3791.exe` | `C:\Windows\SysWOW64\cmd.exe` | 3791.exe |
  | 2016-08-10T21:56:18.000+00:00 | `C:\Windows\System32\conhost.exe` | `C:\Windows\SysWOW64\cmd.exe` | `\??\C:\Windows\system32\conhost.exe 0xffffffff` |
  | 2016-08-10T21:56:18.000+00:00 | `C:\Windows\SysWOW64\cmd.exe` | `C:\Program Files (x86)\PHP\v5.5\php-cgi.exe` | cmd.exe /c "3791.exe 2&gt;&amp;1" |
  | 2016-08-10T21:58:23.000+00:00 | `C:\Windows\SysWOW64\cmd.exe` | `C:\inetpub\wwwroot\joomla\3791.exe` | `C:\Windows\system32\cmd.exe` |
  | 2016-08-10T22:08:13.000+00:00 | `C:\Windows\SysWOW64\cmd.exe` | `C:\inetpub\wwwroot\joomla\3791.exe` | `C:\Windows\system32\cmd.exe` |


### Q110

- **Answer:** AAE3F5A29935E6ABCC2C2754D12A9AF0
- **Stage / ATT&CK:** Command and Control; T1105
- **What the evidence showed:** The Sysmon process-creation event for C:\inetpub\wwwroot\joomla\3791.exe (21:56:18 UTC, parent cmd.exe, run by IUSR) records MD5 AAE3F5A29935E6ABCC2C2754D12A9AF0, which is the answer. The same event records SHA-256 EC78C938...FA45D, which equals the checksum FortiGate logged for the file at 21:52:45, so the two sources agree on which file this is. A search over every Sysmon event mentioning the file returns 55 different MD5 values, because that set includes image-load events; as I understand Sysmon's format those record the hash of the loaded module rather than of the executable, but I did not check this in the raw events. The FortiGate SHA-256 also matches the VirusTotal file ab.exe tied to 3791.exe.
- **Search: every source that mentions the file**
  - Query: `index=botsv1 earliest=0 3791.exe | stats count by sourcetype`
  - Result: 5 result rows from 76 events scanned

  | sourcetype | count |
  | --- | --- |
  | WinEventLog:Security | 3 |
  | XmlWinEventLog:Microsoft-Windows-Sysmon/Operational | 69 |
  | fgt_utm | 1 |
  | stream:http | 2 |
  | suricata | 1 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" 3791.exe | rex field=_raw "<EventID>(?<eid>\d+)<" | rex field=_raw "Name='Image'>(?<img>[^<]*)" | rex field=_raw "MD5=(?<md5>[0-9A-F]{32})" | rex field=_raw "SHA256=(?<sha256>[0-9A-F]{64})" | search eid=1 img="*3791.exe" | table _time eid img md5 sha256`
  - Result: 1 result rows from 1 events scanned
  - Meaning: Sysmon Event ID 1 for 3791.exe at 21:56:18 UTC (parent cmd.exe, run by IUSR); its SHA-256 equals the FortiGate checksum for the same file

  | _time | eid | img | md5 | sha256 |
  | --- | --- | --- | --- | --- |
  | 2016-08-10T21:56:18.000+00:00 | 1 | `C:\inetpub\wwwroot\joomla\3791.exe` | AAE3F5A29935E6ABCC2C2754D12A9AF0 | EC78C938D8453739CA2A370B9C275971EC46CAF6E479DE2B2D04E97CC47FA45D |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" 3791.exe | rex field=_raw "MD5=(?<md5>[0-9A-Fa-f]{32})" | stats count by md5`
  - Result: 55 result rows from 69 events scanned
  - Meaning: all MD5 values in any Sysmon event that mentions the file; this includes other events, so it does not isolate the file's own hash

  | md5 | count |
  | --- | --- |
  | 04B04C070EE3F41EDF92FB3C3D52A404 | 1 |
  | 0E9317A95DD3E678AFCD457DAAD01DA5 | 2 |
  | 10FD6F9A2A86863B906AFFA74CA5D99D | 1 |
  | 170A3370144196F72A04038B652732EF | 1 |
  | 1A811BAFA2114C2FC878507F9F86566C | 1 |
  | 2294AB089A055F4621FDE40DDFAD4D7E | 1 |

  (first 6 of 55 rows shown)


### Q111

- **Answer:** 9709473ab351387aab9e816eff3910b9f28a7a70202e250ed46dba8f820f34a8
- **Stage / ATT&CK:** Initial Access; T1566.001
- **What the evidence showed:** The answer is the SHA-256 of MirandaTateScreensaver.scr.exe, picked from the VirusTotal relations of 23.22.63.114 (see research notes). Moderate confidence; it matched the official answer.
- Found outside Splunk (VirusTotal, OTX, WHOIS sources; see research notes below). The Splunk search below only records the answer in the report.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 "23.22.63.114" | head 2`
  - Result: 2 result rows from 2 events scanned
  - Meaning: MirandaTateScreensaver.scr.exe, VirusTotal first submission 2016-08-16, compiled 2016-05-25, themed executable linked to 23.22.63.114; chosen over software.exe (generic names, beacon-style URL) and etfdbaf5x.exe (first seen 2025). Source: VirusTotal, not Splunk data

### Q112

- **Answer:** hex string, see research notes
- **Stage / ATT&CK:** Resource Development; T1587.001
- **What the evidence showed:** Hex string in a VirusTotal Community comment on the Miranda Tate file; decodes to an English message. Not in Splunk.
- Found outside Splunk (VirusTotal, OTX, WHOIS sources; see research notes below). The Splunk search below only records the answer in the report.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 "23.22.63.114" | head 1`
  - Result: 1 result rows from 1 events scanned
  - Meaning: Hex string in the VirusTotal Community tab of MirandaTateScreensaver.scr.exe, posted by ryan_kovar about 10 years ago (oldest and original); decodes to a plain English message. Other hex comments are copies or unrelated. Source: VirusTotal, not Splunk data

### Q113

- **Answer:** two hex codes, see notes
- **Stage / ATT&CK:** Resource Development; T1583.001
- **What the evidence showed:** From the historic WHOIS of a staged domain. Taken from public sources, not independently verified.
- Found outside Splunk (VirusTotal, OTX, WHOIS sources; see research notes below). The Splunk search below only records the answer in the report.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 "23.22.63.114" | head 3`
  - Result: 3 result rows from 3 events scanned
  - Meaning: two hex codes from the historic WHOIS of waynecorinc.com (Company name + Mailing address fields), concatenated; decodes to 1st2findgetsfreebeerfromryanfindhimtoget; taken from public write-ups and a VirusTotal comment, not independently verified from primary WHOIS history

### Q114

- **Answer:** 12345678
- **Stage / ATT&CK:** Credential Access; T1110.001
- **What the evidence showed:** 412 login POSTs to /joomla/administrator/index.php came from 23.22.63.114. The earliest, at 2016-08-10 21:45:21.226 UTC, submitted 12345678. The table shows only that first row; the follow-on passwords (letmein, qwerty, 1234, 123456 within about 35 ms) came from the CSV export.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="23.22.63.114" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | sort 0 _time | table _time src_ip passwd | head 1`
  - Result: 1 result rows from 412 events scanned
  - Meaning: earliest login POST from 23.22.63.114 at 21:45:21.226 UTC; passwd extracted from form_data; followed by letmein, qwerty, 1234, 123456 within about 35 ms (automated brute force)

  | _time | src_ip | passwd |
  | --- | --- | --- |
  | 2016-08-10T21:45:21.226+00:00 | 23.22.63.114 | 12345678 |


### Q115

- **Answer:** yellow
- **Stage / ATT&CK:** Credential Access; T1110.001
- **What the evidence showed:** A login POST from 23.22.63.114 submitted the six-character password yellow once, at 21:45:30.867 UTC, 9.6 seconds after the first attempt. 213 of the 412 passwords are six characters long. The check that yellow is the only Coldplay title among them came from reviewing that list in the CSV export.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="23.22.63.114" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | eval len=len(passwd) | where len=6 AND passwd="yellow" | table _time src_ip passwd len`
  - Result: 1 result rows from 1 events scanned
  - Meaning: six-character brute-force password that matches the Coldplay song Yellow; found by filtering len(passwd)=6 from form_data; each password was tried once

  | _time | src_ip | passwd | len |
  | --- | --- | --- | --- |
  | 2016-08-10T21:45:30.867+00:00 | 23.22.63.114 | yellow | 6 |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="23.22.63.114" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | eval len=len(passwd) | where len=6 | stats count AS six_char_passwords`
  - Result: 1 result rows from 213 events scanned
  - Meaning: count of six-character brute-force passwords from 23.22.63.114 (213 expected); the list itself was reviewed in a CSV export

  | six_char_passwords |
  | --- |
  | 213 |


### Q116

- **Answer:** batman
- **Stage / ATT&CK:** Credential Access; T1110.001, T1078
- **What the evidence showed:** A login POST from 40.80.148.42 submitted batman at 21:48:05.858 UTC; the brute-force run from 23.22.63.114 had tried the same password at 21:46:33.689 (Q118). All 411 responses with a status (of 412 POSTs) were 303, so status cannot separate success from failure. Admin-only activity followed (installer upload at 21:50:31, Q109), which supports batman being correct.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="40.80.148.42" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | where isnotnull(passwd) | table _time src_ip passwd | head 1`
  - Result: 1 result rows from 1 events scanned
  - Meaning: password submitted at 21:48:05.858 UTC by 40.80.148.42; the scan from 23.22.63.114 had tried it at 21:46:33.689; followed by admin-only actions (installer upload 21:50:31); status 303 did not separate success from failure because all scan responses were 303

  | _time | src_ip | passwd |
  | --- | --- | --- |
  | 2016-08-10T21:48:05.858+00:00 | 40.80.148.42 | batman |

- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="23.22.63.114" http_method=POST uri_path="/joomla/administrator/index.php" | stats count by status`
  - Result: 1 result rows from 412 events scanned
  - Meaning: response status of the login POSTs from 23.22.63.114; 303 expected for all, so status cannot separate success from failure

  | status | count |
  | --- | --- |
  | 303 | 411 |


### Q117

- **Answer:** 6
- **Stage / ATT&CK:** Credential Access; T1110.001
- **What the evidence showed:** Across all 412 login POSTs from 23.22.63.114 the average password length is 6.17 (6.1748), rounded to 6.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="23.22.63.114" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | where isnotnull(passwd) | eval len=len(passwd) | stats avg(len) AS avg_len | eval avg_len_rounded=round(avg_len,0)`
  - Result: 1 result rows from 412 events scanned
  - Meaning: average password length across all 412 brute-force attempts from 23.22.63.114 is 6.17, rounded to 6

  | avg_len | avg_len_rounded |
  | --- | --- |
  | 6.174757281553398 | 6 |


### Q118

- **Answer:** 92.17
- **Stage / ATT&CK:** Credential Access; T1110.001, T1078
- **What the evidence showed:** The search matched two login POSTs containing batman: the earlier at 1470865593.689 (21:46:33.689 UTC, the brute-force run) and the later at 1470865685.858 (21:48:05.858 UTC, the login from 40.80.148.42). The gap is 92.17 seconds. The table has no source IP; the attribution comes from Q116 and the CSV export.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | search passwd="batman" | stats earliest(_time) AS scan_time latest(_time) AS login_time | eval seconds=round(login_time-scan_time,2) | table scan_time login_time seconds`
  - Result: 1 result rows from 2 events scanned
  - Meaning: scan from 23.22.63.114 tried batman at 21:46:33.689 UTC; compromised login from 40.80.148.42 at 21:48:05.858 UTC; difference 92.169 s rounded to 2 decimals

  | scan_time | login_time | seconds |
  | --- | --- | --- |
  | 1470865593.689288 | 1470865685.858372 | 92.17 |


### Q119

- **Answer:** 412
- **Stage / ATT&CK:** Credential Access; T1110.001
- **What the evidence showed:** 412 distinct passwords among 412 login POSTs from 23.22.63.114; none repeated.
- **Search: supporting search**
  - Query: `index=botsv1 earliest=0 sourcetype="stream:http" src_ip="23.22.63.114" http_method=POST uri_path="/joomla/administrator/index.php" | rex field=form_data "passwd=(?<passwd>[^&]+)" | where isnotnull(passwd) | stats dc(passwd) AS unique_passwords count AS attempts`
  - Result: 1 result rows from 412 events scanned
  - Meaning: 412 distinct passwords among 412 login POSTs from 23.22.63.114; none repeated

  | unique_passwords | attempts |
  | --- | --- |
  | 412 | 412 |


## Research notes (outside Splunk)

### Q109 side finding: Joomla installer upload

At 21:50:31, about 2.5 minutes after the admin login, 40.80.148.42 sent a POST to /joomla/administrator/index.php with task=install.install and installtype=upload (target C:\inetpub\wwwroot\joomla\tmp). The body was obfuscated PHP consistent with a web shell (not decoded or run). File-manager requests followed at 21:51. This is separate from the executable that answers Q109. Source: stream:http. ATT&CK candidates: T1190, T1078, T1505.003.

### Q111 and Q112: malware sample

Source: VirusTotal relations for 23.22.63.114 (checked 2026-12-15).

| File | First submitted | Compiled | Decision |
|---|---|---|---|
| MirandaTateScreensaver.scr.exe | 2016-08-16 | 2016-05-25 | Chosen: themed lure, compiled before the attack, first seen days after, linked to the group IP |
| software.exe | 2016-08-12 | 2013-11-28 | Generic names, beacon-style URL |
| etfdbaf5x.exe | 2025-11-30 | 2016-05-25 | Ruled out: first seen 2025 |

The Q112 hex message is in the oldest VirusTotal Community comment on the chosen file and decodes to a joke message from the dataset authors inviting the finder to buy them a beer. Also: ab.exe in the IP's relations has the same SHA-256 as 3791.exe (Q109/Q110).

### Q113: staged domains and WHOIS

**Method.** Followed 23.22.63.114 through passive DNS (VirusTotal, OTX) to the look-alike domains (waynecorinc.com, wanecorpinc.com, wynecorpinc.com, wayneorpinc.com, wayncorpinc.com, waynecorpnc.com; waynecrpinc.com was re-registered in 2023 and excluded). All six were registered 2016-08-09 00:08:15-22 UTC. Then pivoted on their WHOIS records (VirusTotal, OTX, DomainTools, whoxy, WhoisFreaks). Current and 2018+ snapshots were masked or empty, and the domains are no longer registered.

**Result.** The two hex values are in the historic WHOIS of waynecorinc.com (company name and mailing address fields), per public BOTS v1 write-ups; the same string appears as a VirusTotal comment. Joined, they decode to the readable string 1st2findgetsfreebeerfromryanfindhimtoget, another joke from the dataset authors. The answer matched the official one.

**Limitation.** I could not retrieve the historic hex record myself. WhoisFreaks returned one snapshot (registrant Lillian Rose, Toxicodendron Inc, eNom, lillian@po1s0n1vy.com) without hex values, so it did not confirm the hex but did tie the domain to the po1s0n1vy.com registrant.

## Recommended actions and escalation

These are recommendations based on the evidence above, not findings. In a real incident I would escalate to Tier 2 / incident response at once, because an executable ran on the web server.

- **Contain:** isolate the web server (192.168.250.70).
- **Block:** 40.80.148.42 and 23.22.63.114. FortiGate flagged 3791.exe as a virus but only monitored it (action=monitored), so change that policy to block.
- **Credentials:** reset the Joomla admin password, which was in a common-password list, and add login rate limiting and lockout. 412 attempts in about 90 seconds were not stopped.
- **Clean-up:** treat the server as compromised. Remove 3791.exe and the files from the 21:50:31 installer upload, look for web shells, and restore from a known-good backup instead of cleaning in place.
- **Hunt:** search other hosts for the 3791.exe hashes (Q110) and for traffic to 23.22.63.114.
- **Detections to add:** many login POSTs from one IP in a short time; a web-server process (php-cgi.exe) starting cmd.exe or an executable from the web root.
- **Hand-over to Tier 2:** timeline, IP addresses, file name, hashes and the Sysmon process tree.

## Limitations

- Q111-Q113 rely on outside sources. Q113 was not independently verified from primary WHOIS history.
- ATT&CK IDs are my mapping; Q103 and Q117-Q119 are weak fits. Verify on attack.mitre.org.
- Two supporting details came from CSV exports and are not in the recorded searches: the first few brute-force passwords after 12345678 (Q114) and the check that yellow is the only Coldplay title among the 213 six-character passwords (Q115).
- Q116 cannot be confirmed from response status (all 303); it rests on the follow-on admin activity.

## Lessons learned

- Give each recorded search distinct SPL: the tooling merges searches that differ only by a comment.
- A status code that is identical on every response cannot show whether a login worked; use follow-on activity.
- Check numbers from a list against the data (Q119: 412 unique attempts, not the 213 six-character passwords).
- Correct claims when the evidence does not support them (domain registration dates; "confirmed" vs "corroborated").

Full per-search evidence is kept in my private lab notes and is available on request.
