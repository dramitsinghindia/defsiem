# Receiving alerts from Kavach EDR

Kavach's managers can forward every alert as JSON over encrypted syslog. DefSIEM decodes it and raises its own
alert.

## Set up

1. **DefSIEM:** in `/etc/defsiem/server.yml` turn the encrypted receiver on, and restart.

   ```yaml
   listen:
     syslog_tls: 0.0.0.0:6514
   ```

2. **Certificate.** Kavach checks DefSIEM's certificate against `/etc/ssl/root-ca.pem`, its own internal CA, and
   checks the name. Issue DefSIEM a server certificate from that CA for the name Kavach will use:

   ```yaml
   tls:
     syslog_cert: /etc/defsiem/syslog.pem
     syslog_key: /etc/defsiem/syslog-key.pem
   ```

   Only this receiver uses it. Without it the receiver presents DefSIEM's own certificate, which Kavach refuses.

3. **Kavach:** set `siem_syslog_server: "<defsiem-name>:6514"` in the inventory and run the playbook. By default it
   forwards levels 5 and up (`siem_min_level`).

Allow TCP 6514 from the Kavach managers only. As with any syslog source, whoever can reach the port can send an
alert.

## What you get

| Kavach level | DefSIEM rule | Severity |
|---|---|---|
| 15 | `DS-EDR-9001` | critical |
| 12-14 | `DS-EDR-9002` | high |
| 8-11 | `DS-EDR-9003` | medium, one per rule, host and user every 10 minutes |
| 5-7 | none | stored and searchable |

DefSIEM's own process rules and threat-intel lists also run on these events, so one attack can raise a Kavach alert
and a DefSIEM one.

A relay may cut a very long alert short. DefSIEM still raises it, from the level, description and host, without the
rest of the detail.
