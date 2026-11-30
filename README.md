## How to use ##

1. Drop `abuseipdb-ban.conf` into action config folder, such as `action.d`.
2. Put your configs to `abuseipdb-ssh.local.example`, then rename it to `abuseipdb-ssh.local`.
3. Drop `abuseipdb-ssh.local` in jail config folder, such as `jail.d`.
4. Run commands below.
```bash
sudo fail2ban-client -t &&
sudo fail2ban-client reload &&
sudo fail2ban-client status abuseipdb-ssh
```
