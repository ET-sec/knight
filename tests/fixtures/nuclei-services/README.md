# nuclei's lines for a service

Recorded, not written by hand: each `.jsonl` file is the match lines that
containers/nuclei/scan.py printed on 2026-12-31 for a call of the set
`services`, byte for byte, from the image knight-nuclei:79a35aaf87d93f45
(nuclei v3.11.1 built from source). The run had no network. A listener on the
container's own loopback answered as such a service would, so each `ip` is
127.0.0.1, and no real server was asked.

- `ftp.jsonl`: port 21, a file server's greeting. Two lines, ftp-detect and
  vsftpd-detect with the version it read.
- `mail.jsonl`: port 25, a mail server. Three lines, the last with its matcher's
  name and the count of the values scan.py took out.
- `redis.jsonl`: port 6379, an open Redis. One line, exposed-redis.
