---
title: "Run it on a server"
description: "Copy one static binary to the web server and run it as the site's own user, never as root."
weight: 130
---

# Run it on a server

FleetRune is one static binary with no dependencies, so you can copy it to a
web server and scan there. Running it as the account that owns the site gives
it exactly the read access PHP already has, and nothing more. Never run it as
root.

If you can avoid running anything on the server, [scan a snapshot](scan-a-snapshot.md) instead.

[Download and verify](../start/install.md#download) the Linux program on your
own machine, `linux_amd64` for most servers (`uname -m` on the server says
`x86_64`) or `linux_arm64` (`aarch64`), and unpack it. In that folder:

<!-- docs-check: skip (real server) -->
```sh
scp fleetrune deploy@web1.example.com:fleetrune
rsync -rt "$HOME/fleetrune/data/" deploy@web1.example.com:fleetrune-data/
ssh deploy@web1.example.com 'sudo install -m 0755 fleetrune /usr/local/bin/fleetrune &&
  sudo install -d -m 0755 /usr/local/share/fleetrune &&
  sudo install -m 0644 fleetrune-data/*.json /usr/local/share/fleetrune/'
ssh deploy@web1.example.com 'cd /usr/local/share/fleetrune &&
  sudo -u www-data fleetrune scan /var/www/example.com --label=example.com --include-composer \
    --advisories=wordfence.json --advisories=osv-packagist.json --exploited=cisa-kev.json \
    --format=json' > example.com.json
```

Notes:

- Copy the [data](vulnerability-data.md), as above, never the Wordfence API key: it belongs to
  your account and must not be put on a client's server
  ([licence and attribution](vulnerability-data.md#licence-and-attribution)).
- The `install` lines put the program and the data where the site user
  can read them: `www-data` usually cannot read `deploy`'s home directory, and
  `fleetrune-advisories` makes its files readable by their owner only. They hold
  public advisory data, so mode 0644 gives nothing away.
- None of them may be inside the site directory (the data is refused there; a program there
  would be served by the web server).
- Redirect output on your side of the SSH connection, as above, or to a path
  outside the site. Never `> /var/www/example.com/inventory.json`.
- If the site root *is* the account's home directory (some shared hosts set
  it up that way), FleetRune refuses it, and changing `HOME` does not get round
  that. Scan `public_html` or a similar directory if WordPress is there, or a
  snapshot ([more](../troubleshooting.md#scanning-a-site-that-is-your-home-directory)).
- Shared hosting without `sudo`: run it as your hosting account if that
  account owns the site. Check the host's terms first.

## Give it less access

The site's own user can usually also write the site. A dedicated user that can
only read, a read-only mount or a container is safer:
[least privilege](../security/permissions.md#least-privilege-from-easiest-to-strongest).

## Next

- [Schedule it](schedule.md#on-a-clients-server) on the server, every night.
- `fleetrune report example.com.json` shows the saved result as a [report](../start/read-a-report.md).
- [Export it](export-data.md) to a spreadsheet or another tool.
