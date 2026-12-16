# Wazuh decoder and rules for matchbox-defender

matchbox-defender appends one JSON object per line to
`/var/log/matchbox-defender/events.log` for every block, unblock, expiry,
near miss (`suppressed`), circuit-breaker trip and failed apply.

| Rule | Level | Event |
|------|-------|-------|
| 100701 | 5 | `block` |
| 100702 | 3 | `unblock`, `expire` |
| 100703 | 12 | `circuit_breaker` (blocking stopped; something is wrong) |
| 100704 | 12 | `apply_failed` (nginx rejected the change; rolled back) |
| 100705 | 3 | `suppressed` (near miss) |
| 100706 | 5 | `ip_block` (a client address blocked with 444 on every site) |
| 100707 | 3 | `ip_unblock`, `ip_expire` |

## Install

On the **manager**:

```sh
sudo cp matchbox-defender_decoders.xml /var/ossec/etc/decoders/
sudo cp matchbox-defender_rules.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-logtest   # paste a line from events.log to check
sudo systemctl restart wazuh-manager
```

On each **server's agent**, add to `/var/ossec/etc/ossec.conf` (or the agent
group's `agent.conf`):

```xml
<localfile>
  <log_format>json</log_format>
  <location>/var/log/matchbox-defender/events.log</location>
</localfile>
```

With `log_format json` the agent decodes the fields itself; the decoder above
covers agents configured with `syslog` format. Records are written with sorted
keys, so every line starts with `{"clients":`.
