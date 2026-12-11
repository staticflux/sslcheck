# sslcheck

Show TLS/SSL certificate details for servers and certificate files, from the
command line, with nothing but bash and openssl.

```
$ sslcheck https://github.com
== github.com:443 ==
  Protocol:     TLSv1.3, TLS_AES_128_GCM_SHA256
  Verification: OK
  Chain:        3 certificates sent by the server

Certificate 1 of 3
  Subject:      CN=github.com
  Issuer:       CN=Sectigo Public Server Authentication CA DV E36, O=Sectigo Limited, C=GB
  SANs:         DNS:github.com, DNS:www.github.com
  Not before:   2026-10-30 00:00:00 UTC
  Not after:    2027-01-27 23:59:59 UTC (47 days left)
  Key:          EC 256 bit (prime256v1)
  Signature:    ecdsa-with-SHA256
  Serial:       3E1D6026B4B0AEA279DCA2EFBBCED82B
  SHA-256:      7D:C4:D8:5C:...
  (2 more certificates; use --chain to show)
```

## Requirements

- bash 3.2 or newer (macOS's `/bin/bash` works)
- `openssl`: OpenSSL 1.1.1+ or LibreSSL (macOS's `/usr/bin/openssl`).
  Set `OPENSSL=/path/to/openssl` to choose one.
- `date` and `sleep`, present on every Unix-like system

No `timeout`, `sed`, `awk` or `grep` is needed.

## Usage

```
sslcheck [options] TARGET...
COMMAND | sslcheck [options]
```

A TARGET is any of:

| Form | Example |
|------|---------|
| URL | `https://example.com/path`, `imaps://mail.example.com`, `smtp://mx.example.com` (STARTTLS) |
| host, host:port | `example.com`, `example.com:8443` |
| IPv6 | `[2001:db8::1]:443` |
| certificate file | `server.pem`, `bundle.crt`, `cert.der`, `chain.p7b` |
| stdin | `-`, or nothing at all when data is piped in |

With no TARGET, `sslcheck` reads certificate data from stdin. It accepts the
same formats as files, and PEM may be surrounded by other text, as in
`openssl s_client` output. If stdin is empty, or is a terminal, it prints the
usage message instead. Name `-` explicitly to mix stdin with other targets, or
to paste a certificate at the terminal and end it with Ctrl-D.

| Option | Meaning |
|--------|---------|
| `-c`, `--chain` | show every certificate in the chain or file, not just the first |
| `-s`, `--servername NAME` | SNI name to send and verify against |
| `-C`, `--connect ADDR` | connect to ADDR instead of resolving the target (one backend behind a load balancer, a server before DNS cut-over) |
| `-S`, `--starttls PROTO` | smtp, imap, pop3, ftp, xmpp, ldap, postgres, mysql, ... |
| `-A`, `--cafile FILE` | trust a private CA when verifying |
| `-w`, `--warn-days N` | flag certificates expiring within N days (default 30) |
| `-t`, `--timeout SECS` | give up on a server after SECS seconds (default 10) |
| `-p`, `--pem` | print PEM instead of a summary (pipe it to a file or another tool) |
| `-r`, `--raw` | print openssl's full `-text` dump |
| `--no-color` | no colors (`NO_COLOR` is honored too) |

Certificates in the chain that are not displayed are still checked; a problem
with one is reported on a single line.

### Examples

```sh
sslcheck example.com                                   # quick look
sslcheck --chain https://example.com                   # whole chain
sslcheck -C 203.0.113.10 www.example.com               # test one origin server
sslcheck -A internal-ca.pem intranet.corp:8443         # private CA
sslcheck smtp://mx.example.com                         # mail server via STARTTLS
sslcheck --pem example.com > example.pem               # save the certificate
pbpaste | sslcheck                                     # certificate on the clipboard
sslcheck --chain < bundle.p7b                          # piped file
kubectl get secret tls -o jsonpath='{.data.tls\.crt}' | openssl base64 -d -A | sslcheck
sslcheck -w 21 site1.com site2.com /etc/ssl/app.pem || echo "attention needed"
```

## Exit status

The worst result across all targets:

| Code | Meaning |
|------|---------|
| 0 | everything looks fine |
| 1 | a certificate problem: expired, not yet valid, expiring within `--warn-days`, or the chain failed verification (including hostname mismatch) |
| 2 | a check could not run: bad usage, unreadable file, connection failure or timeout |

## Development

```sh
tests/run_tests.sh                               # bash on PATH, openssl on PATH
/bin/bash tests/run_tests.sh                     # bash 3.2 (macOS)
OPENSSL=/usr/bin/openssl tests/run_tests.sh      # LibreSSL (macOS)
shellcheck -x sslcheck tests/run_tests.sh
```

The tests build their own CA and certificates and run a local
`openssl s_server`, so they need no network access. The script can be sourced
(it only runs `main` when executed), which is how the tests reach internal
functions such as `parse_target` and `host_matches_sans`.

Notes for maintainers:

- **Portability:** keep to bash 3.2. That means no associative arrays,
  `mapfile`, `${var,,}`, or `[[ -v ]]`, and no expansion of an array that may
  be empty while `set -u` is on.
- **Date math:** certificate dates are converted to epoch seconds in pure bash
  (`parse_openssl_date`), because `date -d` (GNU) and `date -j` (BSD) are not
  portable.
- **Hostname checks:** when openssl's `s_client` lacks `-verify_hostname`
  (LibreSSL), `host_matches_sans` checks the name against the leaf's SANs
  instead.
- **Input buffering:** file and stdin input is held base64-encoded
  (`openssl base64`), because bash variables cannot hold the NUL bytes in DER
  and stdin can be read only once. `load_certs` decodes it again for each
  format it tries.
- **Timeouts:** `run_with_timeout` is a bash watchdog, because `timeout(1)` is
  not on stock macOS.
