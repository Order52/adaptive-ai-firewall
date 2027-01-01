# Unattended operation

| Unit | When | What |
|---|---|---|
| `afw-lab.service` | at boot, after `gns3server` | starts every lab node, firewall first; retries until all are up |
| `afw-scheduled-backup.timer` | daily 03:30 | encrypted controller backup **with a restore drill** into `~/afw-backups/scheduled`, newest 14 kept |
| `afw-scheduled-geoip.timer` | daily 04:30 | refreshes the country database once it is 32 days old (blocks are refused at 45); waits a day if a demo is running |
| `needrestart` rule | after automatic updates | keeps updates from restarting GNS3, which would cut the power to every VM |

A missed run happens after the next boot. Install with `sudo bash lab/host/automation/install.sh`, undo with
`--remove`. Check with `systemctl list-timers 'afw-*'`, `journalctl -u afw-lab`, or `scripts/preflight.sh`, which
fails if any of them failed.

These backups live on the lab host itself. They protect against a broken controller, not a lost disk: copy them
elsewhere with `scripts/make_offhost_backup.sh`.
