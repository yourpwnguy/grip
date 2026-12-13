# grip architecture

`grip` looks at TLS handshakes. It reads the raw bytes from a live connection or
from a capture file, parses them itself, and reports fingerprints and
certificate details. It doesn't use a TLS library to do the handshake, because
the point of the tool is to see exactly what was sent. A library would take care
of the handshake and hide the details we need.

This document covers how the code is arranged and why. It doesn't describe every flag,
since `grip --help` already does that.

## The two modes

Live mode connects to a host and sends a ClientHello that we build ourselves,
then reads the reply. That tells you what the server agreed to and which
certificate it presented. Pcap mode reads a capture file instead. It puts the
TCP streams back together and finds every ClientHello inside them, which tells
you which clients were talking on the network.

Both modes end in the same place. They build a report, and the report is either
printed for a person or written as JSON.

## How the code is arranged

```
src/
  tls/        parsing the protocol, no I/O
    record.rs         the record layer
    client_hello.rs   reading a ClientHello
    server_hello.rs   reading a ServerHello
    certificate.rs    reading a certificate chain
    builder.rs        building the ClientHello we send
    cursor.rs         a checked reader for length-prefixed fields
    extensions/       one file per extension, plus shared helpers
    version.rs        the TLS version, and the version field that lies
    cipher.rs         cipher suite names
    grease.rs         spotting GREASE values
  fp/         fingerprints, no I/O
  pcap/       reading capture files
  net/        talking to a live server
  output/     turning a report into text
    model.rs          the data we report
    human/            the terminal view
    json.rs, hex.rs
  ui/         how the terminal output looks
  cli/        argument parsing and the main logic
  db/         the fingerprint database, built at build time
  error.rs    one error type for the whole crate
  util/       small helpers
```

The code is grouped by what each part does. The
two parts in `tls` and `fp` do no I/O at all, which means they can be tested
with nothing more than a byte array. `net` and `pcap` are the only parts that
deal with the outside world, one over a socket and one from a file. `output` and
`ui` turn a finished report into text, and `cli` is the only part that knows
about all of them.

Which part may import which is a one-way rule. `cli` can use anything. `output`
can use `ui`, `fp` can use `tls` and the fingerprint database, and `net` and
`pcap` can use `tls` but never each other. Everything else (`tls`, `ui`, `db`,
`util`) depends on nothing in the crate apart from the shared error type.
Nothing below `cli` imports `cli`, so there are no cycles. Helpers that belong
to one part are kept private so another part can't start relying on them by
accident.

## Live mode

The flags are checked and turned into a mode before anything touches the
network, so a combination that can't work fails straight away. The target name
is then looked up, and each address is tried until one accepts a connection.

We build a ClientHello byte by byte, including the SNI when the target is a
hostname, and write it to the socket. Reading continues until the ServerHello
arrives. On TLS 1.2 the certificate comes back in the clear on the same
connection, so we take it from there. On TLS 1.3 it's encrypted, so we open a
second short connection with `rustls` just to fetch it. That fetch is only for
display and never affects a fingerprint.

Fingerprints are computed from the bytes we actually sent and received, and then
the report is printed.

## Pcap mode

The file header is read first, which tells us the byte order and the link type.
Packets are then read one at a time, so the file is never loaded all at once.
Each IPv4 and TCP header becomes a flow key and a piece of payload.

The payload pieces are stored per flow and put back in sequence order. Out of
order and duplicate segments are handled; when there's a gap, the stream ends
there and we work with what we have. Each stream is then scanned for TLS
records, and every ClientHello found is parsed.

The results are grouped by source address and fingerprint, then sorted and
filtered according to the flags.

## What the parser accepts and rejects

The parser is relaxed about things that are allowed and strict about things that
aren't. Every length is checked against the bytes actually left before anything
is read, so a short buffer produces an error instead of a panic. A record can't
claim more than 16384 bytes. A certificate chain is limited to 10 certificates
of 16 KiB each, so a hostile file can't eat all the memory.

An extension we don't recognise is kept and shown by its number. New extensions
have to keep working without a code change. GREASE values are spotted and
removed before hashing, because both the JA3 and JA4 specifications require
that. The TLS version is read from the supported versions extension when it's
there; the old version field says 1.2 for every modern client and can't be
trusted by itself.

ASN.1 is the one thing we don't parse by hand. Certificates go through
`x509-parser`, because writing ASN.1 parsing yourself is a reliable way to
introduce security bugs and there's nothing to gain from it.

## Fingerprints

JA3 hashes the version, cipher suites, extensions, curves and point formats, in
the order they appeared on the wire, using MD5 because that's what the original
specification says.

JA4 is three parts separated by underscores. The first is a readable tag that
describes the version, whether SNI was present, and how many ciphers and
extensions there were. The other two are shortened SHA-256 hashes, one over the
sorted cipher suites and one over the sorted extensions plus signature
algorithms. The sorting happens after GREASE is removed, not before, and getting
that order wrong gives a different fingerprint.

JA4S is the same idea applied to the ServerHello, so it describes the server
instead of the client.

Known fingerprints come from a table built at build time out of
`assets/fingerprints.csv`. Refreshing it is `just update-db`. Nothing is read
from disk at runtime.

## Output

The arguments are defined once with `clap` and then checked into a mode. The
renderers don't make any decisions about the protocol; they only format a report
that was already built.

There are three shapes: the normal terminal view, JSON for scripts, and a single
line for `--quiet`. The terminal view wraps long values instead of cutting them,
so a long certificate subject or a full fingerprint stays readable. It uses
colour only when writing to a terminal, respects `NO_COLOR` and `FORCE_COLOR`,
and writes plain fixed-width output when the report goes to a file.

Bad input never panics. Where possible it produces an error with the offset
where parsing stopped, which is a lot more useful than a stack trace.

## Tests and builds

Tests sit next to the code they test, in the same file. Most of them use byte
sequences built by hand, so a failure points at one field rather than at a
capture file. The terminal output is covered by snapshot tests, which catch
changes to the report by accident.

There's one benchmark for parsing. Continuous integration runs the tests on the
oldest supported Rust version and on stable, then clippy, a format check, a
security audit, and a release build for Linux, macOS and Windows.

## Dependencies

The list is short on purpose. `clap` parses arguments, `thiserror` defines the
error type, and `serde` plus `serde_json` produce the JSON output. `sha2` and
`md-5` do the hashing, `phf` stores the fingerprint table as a perfect hash,
`chrono` formats expiry dates, `hex` renders the raw view, and `terminal_size`
finds the width of the terminal. `csv` runs at build time to read the
fingerprint file.

Two are worth calling out. `x509-parser` reads certificates, since ASN.1 isn't
worth hand-writing. `rustls` is only used to fetch a certificate over TLS 1.3,
and it never performs the handshake we inspect.

The dev dependencies are `insta` for snapshots, `criterion` for the benchmark,
and `proptest`.

## What it doesn't do

Capture files have to contain unfragmented IPv4 packets. IPv6 and IP fragments
are skipped rather than reassembled.

The TCP side handles out of order and duplicate segments, but it isn't a full
TCP implementation. It has no SACK, no window scaling and no retransmission
timer.

QUIC and DTLS are out of scope, so the fingerprint protocol character is always
`t`. There's no live capture either, only files.

There's no configuration file. Everything comes from flags.

The certificate fetched over TLS 1.3 isn't verified. It's there to be read,
including for expired and self-signed hosts, not to be trusted.
