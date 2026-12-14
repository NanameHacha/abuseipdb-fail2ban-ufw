> [!NOTE]
> It has little practical value and is no longer maintained. Normally, ordinary counting is sufficient; if you need convenient management and storage, you can use ipset: https://github.com/NanameHacha/ipset-fail2ban-ufw

## How to Install ##

1. Install `ipset` and `python3`.
```bash
apt update && sudo apt install ipset python3
```
2. Install ipset config patch.
```bash
patch --batch --forward --fuzz=0 --no-backup-if-mismatch -d / -p0 -i /path/to/your/ufw-ssh22-ipset.patch &&
chmod +x /etc/ufw/before.init &&
ufw reload
```
3. Drop `abuseipdb-ban.conf` and `abuseipdb-retry.py` into action config folder, such as `action.d`.
4. Put your configs to `abuseipdb-ssh.local.example`, then rename it to `abuseipdb-ssh.local`.
5. Drop `abuseipdb-ssh.local` and `zzz-abuseipdb-retry.local` in jail config folder, such as `jail.d`.
6. Run commands below.
```bash
fail2ban-client -t &&
fail2ban-client reload &&
fail2ban-client status abuseipdb-ssh
```

## Check List
```bash
ipset list f2b-abuseipdb-ssh4
ipset list f2b-abuseipdb-ssh6
```

## The Number of IP Limitation

The default storage limit for the number of IP addresses is 65536, which is usually sufficient. If you need a higher limit, you can modify the configuration in the patch file or use the following example command to increase the capacity.

```bash
(
  set -o pipefail
  ipset create f2b-abuseipdb-ssh4-new hash:ip family inet maxelem 81920 &&
  ipset save f2b-abuseipdb-ssh4 |
    sed -n 's/^add f2b-abuseipdb-ssh4 /add f2b-abuseipdb-ssh4-new /p' |
    ipset restore &&
  ipset swap f2b-abuseipdb-ssh4 f2b-abuseipdb-ssh4-new &&
  ipset destroy f2b-abuseipdb-ssh4-new
)
```
