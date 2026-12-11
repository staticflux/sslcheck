#!/usr/bin/env bash
# Test suite for sslcheck. Runs under any bash >= 3.2:
#   tests/run_tests.sh              # uses the bash on PATH
#   /bin/bash tests/run_tests.sh    # e.g. macOS's bash 3.2
# Needs only openssl (to build fixtures and run a local TLS server).

set -u
exec </dev/null   # sslcheck reads stdin when given no targets

TESTS_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
SSLCHECK="$TESTS_DIR/../sslcheck"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/sslcheck-tests.XXXXXX")
SERVER_PIDS=""

cleanup() {
    local pid
    for pid in $SERVER_PIDS; do
        { kill -CONT "$pid"; kill "$pid"; wait "$pid"; } 2>/dev/null
    done
    rm -rf "$WORK"
}
trap cleanup EXIT

# ---------------------------------------------------------------- helpers

PASS=0
FAIL=0
CURRENT=""
OUT=""
RC=0

t() { CURRENT=$1; }

ok()   { PASS=$((PASS + 1)); }
fail() { FAIL=$((FAIL + 1)); printf 'FAIL: %s\n      %s\n' "$CURRENT" "$1"; }

# run CMD...  -> captures combined stdout+stderr in OUT and exit status in RC
run() { OUT=$("$@" 2>&1); RC=$?; }

# sslcheck ARGS... -> runs the script under the same bash running the tests
sslcheck() { run "$BASH" "$SSLCHECK" "$@"; }

assert_rc() {
    if [ "$RC" -eq "$1" ]; then ok; else fail "expected exit $1, got $RC. Output:
$OUT"; fi
}
assert_contains() {
    case $OUT in *"$1"*) ok ;; *) fail "expected output to contain '$1'. Output:
$OUT" ;; esac
}
assert_not_contains() {
    case $OUT in *"$1"*) fail "expected output NOT to contain '$1'. Output:
$OUT" ;; *) ok ;; esac
}
assert_eq() {
    if [ "$1" = "$2" ]; then ok; else fail "expected '$2', got '$1'"; fi
}
count_of() { # count_of NEEDLE -> number of lines in OUT containing NEEDLE
    local n=0 line
    while IFS= read -r line; do
        case $line in *"$1"*) n=$((n + 1)) ;; esac
    done <<EOF
$OUT
EOF
    echo "$n"
}

# --------------------------------------------------------------- fixtures

F=$WORK/fixtures
mkdir -p "$F"

make_fixtures() {
    local ossl="openssl"
    # Test CA
    $ossl req -x509 -newkey rsa:2048 -nodes -keyout "$F/ca.key" -out "$F/ca.pem" \
        -subj "/O=sslcheck tests/CN=Test Root CA" -days 3650 \
        -addext "basicConstraints=critical,CA:TRUE" \
        -addext "keyUsage=critical,keyCertSign,cRLSign" || return 1

    # sign NAME DAYS-or-"expired" [KEYTYPE]
    sign() {
        local name=$1 validity=$2 keyalg=${3:-rsa:2048} dates
        $ossl req -newkey "$keyalg" -nodes -keyout "$F/$name.key" -out "$F/$name.csr" \
            -subj "/O=sslcheck tests/CN=localhost" || return 1
        if [ "$validity" = expired ]; then
            dates="-not_before 20200101000000Z -not_after 20210101000000Z"
        else
            dates="-days $validity"
        fi
        # shellcheck disable=SC2086
        $ossl x509 -req -in "$F/$name.csr" -CA "$F/ca.pem" -CAkey "$F/ca.key" \
            -out "$F/$name.pem" $dates \
            -extfile <(printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n') || return 1
    }
    sign leaf 365 || return 1
    sign ecleaf 365 ec:<($ossl ecparam -name prime256v1) || return 1
    sign expired expired || return 1
    sign soon 5 || return 1

    $ossl x509 -in "$F/leaf.pem" -outform DER -out "$F/leaf.der" || return 1
    cat "$F/leaf.pem" "$F/ca.pem" > "$F/chain.pem"
    $ossl crl2pkcs7 -nocrl -certfile "$F/chain.pem" -out "$F/chain.p7b" || return 1
    printf 'this is not a certificate\n' > "$F/garbage.txt"
}

if ! make_fixtures >"$WORK/fixtures.log" 2>&1; then
    echo "could not build test fixtures:"; cat "$WORK/fixtures.log"; exit 1
fi

echo "Running sslcheck tests with bash $BASH_VERSION and $(openssl version)"

# ============================================================ unit tests
# Source the script to reach its functions; main must not run.

# shellcheck source=SCRIPTDIR/../sslcheck
. "$SSLCHECK"
set +e  # the script may enable errexit; the tests manage status themselves

pt() { # pt TARGET -> "kind|host|port|starttls" or "error"
    if parse_target "$1" 2>/dev/null; then
        echo "$T_KIND|$T_HOST|$T_PORT|$T_STARTTLS"
    else
        echo "error"
    fi
}

t "parse: https URL with path"        ; assert_eq "$(pt 'https://example.com/a/b?c=d')" "net|example.com|443|"
t "parse: bare host"                  ; assert_eq "$(pt 'example.com')" "net|example.com|443|"
t "parse: host:port"                  ; assert_eq "$(pt 'example.com:8443')" "net|example.com|8443|"
t "parse: URL with port"              ; assert_eq "$(pt 'https://example.com:8443/x')" "net|example.com|8443|"
t "parse: URL with userinfo"          ; assert_eq "$(pt 'https://user:pw@example.com/')" "net|example.com|443|"
t "parse: smtp scheme uses STARTTLS"  ; assert_eq "$(pt 'smtp://mail.example.com')" "net|mail.example.com|25|smtp"
t "parse: imaps scheme"               ; assert_eq "$(pt 'imaps://mail.example.com')" "net|mail.example.com|993|"
t "parse: uppercase scheme"           ; assert_eq "$(pt 'HTTPS://Example.com')" "net|Example.com|443|"
t "parse: bracketed IPv6 with port"   ; assert_eq "$(pt '[2001:db8::1]:8443')" "net|2001:db8::1|8443|"
t "parse: IPv6 URL"                   ; assert_eq "$(pt 'https://[::1]/')" "net|::1|443|"
t "parse: unknown scheme rejected"    ; assert_eq "$(pt 'gopher://example.com')" "error"
t "parse: non-numeric port rejected"  ; assert_eq "$(pt 'example.com:abc')" "error"
t "parse: port out of range rejected" ; assert_eq "$(pt 'example.com:70000')" "error"
t "parse: empty target rejected"      ; assert_eq "$(pt '')" "error"
t "parse: - is stdin"               ; assert_eq "$(pt -)" "stdin|||"
t "parse: existing file"              ; assert_eq "$(pt "$F/leaf.pem")" "file|||"
t "parse: missing ./path is an error" ; assert_eq "$(pt './no/such/cert.pem')" "error"

SANS="DNS:localhost, DNS:*.example.com, IP Address:127.0.0.1"
hm() { if host_matches_sans "$1" "$SANS"; then echo match; else echo no; fi; }
t "hostname: exact DNS name"              ; assert_eq "$(hm localhost)" match
t "hostname: case-insensitive"            ; assert_eq "$(hm LocalHost)" match
t "hostname: trailing dot ignored"        ; assert_eq "$(hm localhost.)" match
t "hostname: wildcard covers one label"   ; assert_eq "$(hm www.example.com)" match
t "hostname: wildcard not two labels"     ; assert_eq "$(hm a.b.example.com)" no
t "hostname: wildcard not the apex"       ; assert_eq "$(hm example.com)" no
t "hostname: IP matches IP entry"         ; assert_eq "$(hm 127.0.0.1)" match
t "hostname: unrelated name"              ; assert_eq "$(hm other.example)" no
t "hostname: suffix trick rejected"       ; assert_eq "$(hm evil-localhost)" no
t "hostname: IP vs DNS entry not mixed"   ; assert_eq "$(SANS='DNS:10.0.0.1'; hm 10.0.0.1)" no

# A stand-in openssl that reports what kind of stdin it was given. Input is
# over 64 KB because bash 5 backs larger here-strings with a temp file.
printf '%s\n' '#!/bin/sh' \
    'if [ -p /dev/stdin ]; then echo pipe; elif [ -f /dev/stdin ]; then echo file; else echo other; fi' \
    'cat >/dev/null' >"$WORK/stdin-kind"
chmod +x "$WORK/stdin-kind"
BIG=$(printf '%070000d' 0)
t "decode: input reaches openssl through a pipe, not a temp file"
assert_eq "$(OPENSSL="$WORK/stdin-kind" decode "$BIG")" pipe

t "epoch: Y2K"              ; assert_eq "$(openssl_date_to_epoch 'Jan  1 00:00:00 2000 GMT')" 946684800
t "epoch: leap day"           ; assert_eq "$(openssl_date_to_epoch 'Feb 29 12:34:56 2024 GMT')" 1709210096
t "epoch: past 2038"          ; assert_eq "$(openssl_date_to_epoch 'Jan 19 03:14:08 2038 GMT')" 2147483648
t "epoch: 2100 not leap"      ; assert_eq "$(openssl_date_to_epoch 'Mar  1 00:00:00 2100 GMT')" 4107542400
t "epoch: garbage rejected"   ; openssl_date_to_epoch 'not a date' >/dev/null 2>&1; RC=$?; assert_rc 1

# ============================================================ file inputs

t "file: shows subject, issuer and SANs"
sslcheck "$F/leaf.pem"
assert_rc 0
assert_contains "CN=localhost"
assert_contains "CN=Test Root CA"
assert_contains "DNS:localhost"
assert_contains "IP Address:127.0.0.1"

t "file: shows key, signature, serial and fingerprint"
sslcheck "$F/leaf.pem"
assert_contains "RSA 2048 bit"
assert_contains "sha256WithRSAEncryption"
assert_contains "Serial:"
assert_contains "SHA-256:"

t "file: EC key described"
sslcheck "$F/ecleaf.pem"
assert_rc 0
assert_contains "Key:          EC 256 bit (prime256v1)"

t "file: days remaining shown for valid cert"
sslcheck "$F/leaf.pem"
assert_contains "days left"

t "file: expired cert flagged, exit 1"
sslcheck "$F/expired.pem"
assert_rc 1
assert_contains "EXPIRED"

t "file: soon-to-expire cert warns, exit 1"
sslcheck "$F/soon.pem"
assert_rc 1
assert_contains "expires soon"

t "file: --warn-days lowers the threshold"
sslcheck --warn-days 2 "$F/soon.pem"
assert_rc 0
assert_not_contains "expires soon"

t "file: DER input"
sslcheck "$F/leaf.der"
assert_rc 0
assert_contains "CN=localhost"

t "file: PEM without trailing newline"
printf '%s' "$(<"$F/leaf.pem")" > "$F/nonl.pem"
sslcheck "$F/nonl.pem"
assert_rc 0
assert_contains "CN=localhost"

t "file: bundle shows only first cert by default"
sslcheck "$F/chain.pem"
assert_rc 0
assert_eq "$(count_of 'Subject:')" 1
assert_contains "1 more certificate"

t "file: --chain shows every cert in a bundle"
sslcheck --chain "$F/chain.pem"
assert_rc 0
assert_eq "$(count_of 'Subject:')" 2

t "file: PKCS#7 bundle"
sslcheck --chain "$F/chain.p7b"
assert_rc 0
assert_eq "$(count_of 'Subject:')" 2

t "file: --pem prints the certificate"
sslcheck --pem "$F/leaf.der"
assert_rc 0
assert_contains "-----BEGIN CERTIFICATE-----"
assert_not_contains "Subject:"

t "file: --raw prints openssl's full text dump"
sslcheck --raw "$F/leaf.pem"
assert_rc 0
assert_contains "X509v3 extensions"

t "file: not a certificate -> exit 2"
sslcheck "$F/garbage.txt"
assert_rc 2
assert_contains "no certificate found"

t "file: several targets in one run, worst status wins"
sslcheck "$F/leaf.pem" "$F/expired.pem"
assert_rc 1
assert_eq "$(count_of 'Subject:')" 2

# ============================================================ stdin

while IFS= read -r line; do printf '%s\r\n' "$line"; done <"$F/leaf.pem" >"$F/crlf.pem"
{
    echo "CONNECTED(00000003)"
    echo "depth=0 O = sslcheck tests, CN = localhost"
    echo "---"
    echo "Certificate chain"
    printf '%s\n' "$(<"$F/leaf.pem")"
    echo "---"
    echo "Verify return code: 0 (ok)"
} >"$F/noisy.txt"
openssl rand 512 >"$F/random.bin"

t "stdin: PEM"
sslcheck <"$F/leaf.pem"
assert_rc 0
assert_contains "(stdin)"
assert_contains "CN=localhost"

t "stdin: DER"
sslcheck <"$F/leaf.der"
assert_rc 0
assert_contains "CN=localhost"

t "stdin: bundle with --chain"
sslcheck --chain <"$F/chain.pem"
assert_rc 0
assert_eq "$(count_of 'Subject:')" 2

t "stdin: PKCS#7"
sslcheck --chain <"$F/chain.p7b"
assert_rc 0
assert_eq "$(count_of 'Subject:')" 2

t "stdin: PEM inside other text (s_client output)"
sslcheck <"$F/noisy.txt"
assert_rc 0
assert_contains "CN=localhost"

t "stdin: CRLF line endings"
sslcheck <"$F/crlf.pem"
assert_rc 0
assert_contains "CN=localhost"

t "stdin: no trailing newline"
sslcheck <"$F/nonl.pem"
assert_rc 0
assert_contains "CN=localhost"

t "stdin: --pem from DER"
sslcheck --pem <"$F/leaf.der"
assert_rc 0
assert_contains "-----BEGIN CERTIFICATE-----"

t "stdin: text garbage -> exit 2"
sslcheck <"$F/garbage.txt"
assert_rc 2
assert_contains "no certificate found"

t "stdin: binary garbage -> exit 2, no bash warnings"
sslcheck <"$F/random.bin"
assert_rc 2
assert_contains "no certificate found"
assert_not_contains "null byte"

t "stdin: empty and no targets -> usage"
sslcheck </dev/null
assert_rc 2
assert_contains "Usage:"

t "stdin: ignored when targets are given"
sslcheck "$F/leaf.pem" <"$F/expired.pem"
assert_rc 0
assert_eq "$(count_of 'Subject:')" 1

t "stdin: - mixed with a file"
sslcheck - "$F/expired.pem" <"$F/leaf.pem"
assert_rc 1
assert_eq "$(count_of 'Subject:')" 2

t "stdin: trailing whitespace on PEM lines (copied from a terminal)"
while IFS= read -r line; do printf '%s  \t\n' "$line"; done <"$F/leaf.pem" >"$F/trailing.pem"
sslcheck <"$F/trailing.pem"
assert_rc 0
assert_contains "CN=localhost"

# A closed stdin (sslcheck <&-, or a daemon that closed fd 0) must not hang.
# sslcheck_closed_stdin ARGS... runs it with fd 0 closed under a 10 s
# watchdog (run_with_timeout, from the sourced script). The close happens
# inside bash -c, because an async command's stdin would otherwise become
# /dev/null. Output goes through a file, not a pipe, so a stuck child that
# outlives the watchdog cannot hang the suite.
sslcheck_closed_stdin() {
    run_with_timeout 10 "$BASH" -c 'exec <&-; exec "$@"' sh "$BASH" "$SSLCHECK" "$@" \
        >"$WORK/closed.out" 2>&1
    RC=$?
    OUT=$(<"$WORK/closed.out")
}

t "stdin: closed and no targets -> usage, no hang"
sslcheck_closed_stdin
assert_rc 2
assert_contains "Usage:"

t "stdin: closed with explicit - -> exit 2, no hang"
sslcheck_closed_stdin -
assert_rc 2
assert_contains "stdin is closed"

t "stdin: - given twice -> exit 2"
sslcheck - - <"$F/leaf.pem"
assert_rc 2
assert_contains "only be read once"

# ============================================================ network
# A real openssl s_server on 127.0.0.1 stands in for a remote host.

tcp_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# start_server CERT KEY [extra s_server args...] -> sets PORT and SERVER_PID
start_server() {
    local cert=$1 key=$2 tries=0
    shift 2
    PORT=$((20000 + RANDOM % 20000))
    while tcp_open "$PORT"; do PORT=$((20000 + RANDOM % 20000)); done
    openssl s_server -accept "127.0.0.1:$PORT" -cert "$cert" -key "$key" \
        -www -quiet "$@" </dev/null >/dev/null 2>&1 &
    SERVER_PID=$!
    SERVER_PIDS="$SERVER_PIDS $SERVER_PID"
    until tcp_open "$PORT"; do
        tries=$((tries + 1))
        if [ "$tries" -gt 100 ]; then echo "s_server did not start"; exit 1; fi
        sleep 0.1
    done
}

start_server "$F/leaf.pem" "$F/leaf.key" -cert_chain "$F/ca.pem"
GOOD=$PORT

t "net: trusted chain verifies, exit 0"
sslcheck --cafile "$F/ca.pem" "localhost:$GOOD"
assert_rc 0
assert_contains "Verification: OK"
assert_contains "TLSv1."
assert_contains "CN=localhost"

t "net: URL form with path"
sslcheck --cafile "$F/ca.pem" "https://localhost:$GOOD/some/path?x=1"
assert_rc 0
assert_contains "Verification: OK"

t "net: untrusted CA fails verification, exit 1"
sslcheck "localhost:$GOOD"
assert_rc 1
assert_contains "Verification: FAILED"

t "net: SNI/hostname mismatch fails verification"
sslcheck --cafile "$F/ca.pem" --servername other.example "localhost:$GOOD"
assert_rc 1
assert_contains "hostname mismatch"

t "net: --connect reaches a specific address, hostname still checked"
sslcheck --cafile "$F/ca.pem" --connect 127.0.0.1 "localhost:$GOOD"
assert_rc 0
assert_contains "via 127.0.0.1"
assert_contains "Verification: OK"

t "net: leaf only by default, chain count reported"
sslcheck --cafile "$F/ca.pem" "localhost:$GOOD"
assert_eq "$(count_of 'Subject:')" 1
assert_contains "2 certificates sent"

t "net: --chain shows every certificate the server sent"
sslcheck --cafile "$F/ca.pem" --chain "localhost:$GOOD"
assert_eq "$(count_of 'Subject:')" 2

t "net: --pem prints the leaf only"
sslcheck --pem "localhost:$GOOD"
assert_eq "$(count_of 'BEGIN CERTIFICATE')" 1

t "net: --pem --chain prints the whole chain"
sslcheck --pem --chain "localhost:$GOOD"
assert_eq "$(count_of 'BEGIN CERTIFICATE')" 2

start_server "$F/expired.pem" "$F/expired.key" -cert_chain "$F/ca.pem"
t "net: expired server certificate, exit 1"
sslcheck --cafile "$F/ca.pem" "localhost:$PORT"
assert_rc 1
assert_contains "EXPIRED"

t "net: connection refused, exit 2"
CLOSED=$((20000 + RANDOM % 20000)); while tcp_open "$CLOSED"; do CLOSED=$((CLOSED + 1)); done
sslcheck "127.0.0.1:$CLOSED"
assert_rc 2
assert_contains "connection failed"

# A stopped s_server still has its socket listening: TCP connects, the TLS
# handshake never answers. That is exactly a hung/filtered server.
start_server "$F/leaf.pem" "$F/leaf.key"
kill -STOP "$SERVER_PID"
t "net: unresponsive server times out, exit 2"
started=$SECONDS
sslcheck --timeout 2 "127.0.0.1:$PORT"
elapsed=$((SECONDS - started))
assert_rc 2
assert_contains "timed out"
if [ "$elapsed" -le 5 ]; then ok; else fail "took ${elapsed}s, expected about 2s"; fi
kill -CONT "$SERVER_PID"

# ============================================================ CLI

# curl -sSL .../sslcheck | bash -s -- host  must work: bash leaves
# BASH_SOURCE unset when the script comes from stdin or -c.
t "run: piped into bash -s (curl | bash)"
run "$BASH" -s -- "$F/leaf.pem" <"$SSLCHECK"
assert_rc 0
assert_contains "CN=localhost"

t "run: script text passed to bash -c"
run "$BASH" -c "$(<"$SSLCHECK")" sslcheck "$F/leaf.pem"
assert_rc 0
assert_contains "CN=localhost"

t "cli: --help"
sslcheck --help
assert_rc 0
assert_contains "Usage:"

t "cli: no targets -> usage error"
sslcheck
assert_rc 2
assert_contains "Usage:"

t "cli: unknown option -> exit 2"
sslcheck --bogus "$F/leaf.pem"
assert_rc 2
assert_contains "unknown option"

t "cli: --warn-days needs a number"
sslcheck --warn-days soon "$F/leaf.pem"
assert_rc 2

# ================================================================ summary

echo
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
