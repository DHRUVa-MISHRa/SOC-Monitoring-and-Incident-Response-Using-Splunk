# SOC Monitoring and Incident Response with Splunk

A home-lab project: Windows security monitoring and SSH failed-login detection using Splunk Enterprise, with a firewall response using UFW.

## Lab
| Machine | Role |
|---|---|
| Kali Linux (192.168.70.130) | Splunk Enterprise, SSH server, UFW |
| Windows (192.168.70.137 / .147) | Universal Forwarder, SSH client for test logins |

## What it does
- Collects Windows Application, Security and System logs in `index=windows`
- Windows SOC dashboard and five saved alerts
- Collects `auth.log` and `ufw.log` in `index=ssh_lab`
- Finds failed SSH logins by source IP, username and time window

## Detection query
```
index=ssh_lab sourcetype=linux_secure "Failed password"
| rex "from (?<src_ip>\d{1,3}(?:\.\d{1,3}){3}) port"
| bin _time span=5m
| stats count by _time, src_ip
| where count >= 5
```

## Result
3 failed logins and 1 success from the test IP. This is below the threshold of 5, so the rule returned no result.

## Known limitations
- Threshold trigger and alert firing are not yet verified
- Dashboard "total failed logins" shows a time value instead of a count
- UFW also blocked forwarder port 9997
- Single-IP blocking needs a retest with correct rule order

## Screenshots
### windows log sources
![windows_log_sources](screenshots/01_windows_log_sources.png)

### windows eventcodes
![windows_eventcodes](screenshots/02_windows_eventcodes.png)

### dashboard total and failed
![dashboard_total_and_failed](screenshots/03_dashboard_total_and_failed.png)

### dashboard login activity
![dashboard_login_activity](screenshots/04_dashboard_login_activity.png)

### dashboard privilege activity
![dashboard_privilege_activity](screenshots/05_dashboard_privilege_activity.png)

### alert brute force
![alert_brute_force](screenshots/06_alert_brute_force.png)

### event 1102
![event_1102](screenshots/07_event_1102.png)

### event 4720
![event_4720](screenshots/08_event_4720.png)

### event 7045
![event_7045](screenshots/09_event_7045.png)

### ssh service
![ssh_service](screenshots/10_ssh_service.png)

### test user
![test_user](screenshots/11_test_user.png)

### add auth log
![add_auth_log](screenshots/12_add_auth_log.png)

### failed logins
![failed_logins](screenshots/13_failed_logins.png)

### spl source ip
![spl_source_ip](screenshots/14_spl_source_ip.png)

### spl username
![spl_username](screenshots/15_spl_username.png)

### spl threshold
![spl_threshold](screenshots/16_spl_threshold.png)

### spl success after failure
![spl_success_after_failure](screenshots/17_spl_success_after_failure.png)

### ssh dashboard
![ssh_dashboard](screenshots/18_ssh_dashboard.png)

### ufw deny rule
![ufw_deny_rule](screenshots/19_ufw_deny_rule.png)

### ssh timeout
![ssh_timeout](screenshots/20_ssh_timeout.png)

### ufw blocked packets
![ufw_blocked_packets](screenshots/21_ufw_blocked_packets.png)

## Disclaimer
For learning only. All tests were run on my own lab machines.
