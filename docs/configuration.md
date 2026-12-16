# Configuration and filters

Kickoutchi reads one TOML file for settings that persist: protection policy,
display defaults, and endpoint labels. `list`, the TUI search, and `watch` also
take filters on the command line. This page is the full reference for both.

`kickoutchi` and `kick` behave the same.

## Configuration file

### Path selection and loading

Without `--config`, Kickoutchi reads `kickoutchi/config.toml` inside the
configuration directory your OS reports:

| Platform | Default path |
| --- | --- |
| Linux | `$XDG_CONFIG_HOME/kickoutchi/config.toml`, or `~/.config/kickoutchi/config.toml` when `XDG_CONFIG_HOME` is unset |
| macOS | `~/Library/Application Support/kickoutchi/config.toml` |
| Windows | `%APPDATA%\kickoutchi\config.toml` |

If the OS reports no configuration directory, or the file doesn't exist,
Kickoutchi uses its built-in defaults. Any other problem reading the default
file, such as a permission or I/O error, is fatal.

`--config FILE` selects an exact path. It can go before or after the
subcommand:

```sh
kick --config ./kickoutchi.toml list
kick watch --config ./kickoutchi.toml
```

#### Running under sudo

`sudo` normally resets `HOME` to root's and drops `XDG_CONFIG_HOME`, so the
default path would point at root's configuration. On Linux and macOS, when
Kickoutchi runs as root and `SUDO_UID` names another user, it first looks for
that user's file below the home directory in the account database:
`~/.config/kickoutchi/config.toml` on Linux and
`~/Library/Application Support/kickoutchi/config.toml` on macOS. If that file
doesn't exist, it reads root's default path. Your protected names, labels, and
confirmation settings still apply to `sudo kick`.

Root traverses the path below that home directory without following symlinks and
reads the file only if it's a regular file owned by the user who ran sudo. Any
symlink inside that path (including symlinked dotfiles or config directories) or
a file owned by another user is an error, so root never follows user-controlled
links with its own permissions. If your config lives behind a symlink or under
`XDG_CONFIG_HOME`, pass it explicitly with `--config FILE`, which reads exactly
the file you name.

Preserved `HOME` and `XDG_CONFIG_HOME` values are ignored under sudo; when the
invoking user has no file, Kickoutchi falls back to root's account-database
config directory instead. `SUDO_UID` is ignored unless the process is running as
root.

A file you name with `--config` must exist and be readable. If it's missing,
that's an error; Kickoutchi doesn't fall back to the default path or to built-in
defaults.

On Linux and macOS, a configuration file, explicit or default, must be a
regular file, a symlink to one, or a character device such as `/dev/null`,
which reads as an empty file. A FIFO, socket, directory, or block device is an
error, including process substitution such as `--config <(...)`. The file is
opened without blocking, so a FIFO with no writer fails at once instead of
stalling startup.

Configuration input must be valid UTF-8 and no larger than 65,536 bytes (64
KiB). Exactly 65,536 bytes is accepted; byte 65,537 is rejected. Reads stop
after the first excess byte, although a slow filesystem can still delay
reading a regular file. Invalid TOML, wrong value types, unknown top-level
keys, and unknown keys inside `[[ports]]` are fatal, and the error names the
file.

### Precedence

Settings resolve in this order, lowest priority first:

1. Built-in defaults.
2. Values present in the selected configuration file.
3. Applicable CLI overrides.

A key you leave out keeps the value from the layer below. An empty file is
valid and gives you every built-in default.

`--refresh-interval SECONDS` is the global CLI override for
`refresh_interval_seconds`; it accepts `1..=3600`. For `list`, `--sort MODE`
overrides `default_sort` for that invocation. There are no CLI overrides for
`hide_system_processes`, `confirm_force_kill`, `protected_processes`, or
`ports`.

Global `--verbose`/`-v` is not a configuration override. It makes `kick why`
print every probe result, evidence item, and collection gap instead of one line
per endpoint, and does not change other commands.

The watch polling interval is separate: `watch --interval` does not use
`refresh_interval_seconds`.

### Keys

| Key | TOML type | Default | Valid values and effect |
| --- | --- | --- | --- |
| `refresh_interval_seconds` | integer | `3` | `1..=3600`. Controls TUI automatic recollection. The global `--refresh-interval` overrides it. |
| `default_sort` | string | `"port"` | Exactly `"port"`, `"pid"`, `"protocol"`, `"process"`, `"parent"`, or `"scope"`. Sets the initial TUI sort and the `list` sort when `--sort` is absent. |
| `hide_system_processes` | boolean | `false` | When `true`, `list` and the TUI hide rows that Kickoutchi classifies, conservatively, as system or service processes. It does not affect `watch` or `list --snapshot-json`. A row whose owner is hidden has no PID to classify and stays visible, so this hides more rows under `sudo` than for a normal user. |
| `confirm_force_kill` | boolean | `true` | When `true`, force kill uses stronger typed confirmation unless `--yes` applies. It does not weaken protected-process confirmation. |
| `docker_enrichment` | boolean | N/A | Deprecated compatibility key. Docker details were removed; both `true` and `false` are accepted and ignored so older configuration files still load. Non-boolean values remain invalid. |
| `check_for_updates` | boolean | N/A | Deprecated compatibility key. Both `true` and `false` are accepted and ignored so older configuration files still load. Kickoutchi performs no automatic update check. Non-boolean values remain invalid. |
| `protected_processes` | array of strings | `[]` as a configured extension | Adds names to the built-in protected set; it never replaces that set. Empty names are invalid. The merged, exactly deduplicated set may contain at most 256 names. |
| `ports` | array of tables | empty | Defines up to 256 validated endpoint label selectors. See [Endpoint labels](#endpoint-labels). |

Every sort mode gives a stable order. `scope` puts public endpoints first, then
local-interface, then loopback. In the TUI, `s` cycles away from the configured
starting sort.

Kickoutchi accepts no other top-level keys. Its internal event-loop timing
isn't configurable.

### Environment

Setting `NO_COLOR` to any non-empty value removes colors from the TUI. Bold and
reverse video remain, so the selected row and row emphasis stay readable. `sudo`
drops `NO_COLOR` unless its policy keeps it; use `sudo NO_COLOR=1 kick` or
`sudo --preserve-env=NO_COLOR kick`.

### Protected process extension

The built-in protected names are:

```text
docker
docker.exe
dockerd
dockerd.exe
docker-proxy
docker-proxy.exe
Docker Desktop.exe
com.docker.backend
com.docker.backend.exe
postgres
postgres.exe
systemd
System
smss.exe
csrss.exe
wininit.exe
services.exe
lsass.exe
svchost.exe
winlogon.exe
explorer.exe
dwm.exe
WindowServer
```

Your names extend this list. Exact duplicates, of a built-in name or of one
earlier in your list, are dropped before the 256-name limit applies to the
merged list. An empty array is valid; an empty string isn't. Any other string
passes validation, including one with spaces, but it only ever matches a whole
process name, never part of one.

Matching follows platform process-name conventions:

- Linux and macOS compare names exactly and case-sensitively.
- Linux also recognizes the first 15 bytes of a longer configured name, because
  `/proc/<pid>/comm` exposes only that prefix. When the cut splits a UTF-8
  character, the partial character becomes U+FFFD on both sides, as Kickoutchi
  reads `comm`.
- macOS also accepts a configured name followed by `:` or ASCII whitespace in
  the process name, as in a `postgres: checkpointer` title. A configured name
  also matches the executable's file name exactly, because the kernel process
  name is truncated. Rows, filters, tree and group kills, `inspect`, and the
  final check before a signal all apply this rule. An unreadable executable
  path adds no protection.
- Windows compares process names case-insensitively, including Unicode casing
  on a native Windows build.
- No platform uses arbitrary substring matching for protection.

A protected process is confirmed by typing its PID, or its process name as the
prompt shows it. When the displayed name is empty or starts or ends with
whitespace, the prompt offers only the PID, and an empty answer never confirms.

An added name counts everywhere protection matters, including kill
confirmation and the `protected:` filter. Nothing you add can remove protection
from a built-in name.

## Endpoint labels

Each `[[ports]]` table gives a label to one exact endpoint, or to every address
for one protocol and port.

```toml
[[ports]]
protocol = "tcp"
address = "127.0.0.1"
port = 3000
label = "web dev"

[[ports]]
protocol = "tcp"
address = "*"
port = 3000
label = "any-address fallback"

[[ports]]
protocol = "udp"
address = "fe80::1"
scope_id = 7
port = 5353
label = "scoped discovery"
```

### Selector fields

| Field | Required | Validation |
| --- | --- | --- |
| `protocol` | Yes | String, exactly lowercase `"tcp"` or `"udp"`. |
| `address` | Yes | `"*"` or a literal IPv4/IPv6 address. Exact address text is limited to 64 UTF-8 bytes. Hostnames, DNS names, CIDR ranges, interface names, and `%zone` syntax are invalid. |
| `port` | Yes | Integer in `1..=65535`. |
| `scope_id` | No | Integer in `1..=4294967295`; valid only with an exact IPv6 address. |
| `label` | Yes | Nonempty safe visible Unicode, at most 128 UTF-8 bytes, with no leading or trailing Unicode whitespace. |

Unknown selector fields and missing required fields are errors naming the zero-based
selector index, such as `ports[0]`. At most 256 selectors are accepted.

A label of only whitespace is invalid. Kickoutchi rejects control characters
and default-ignorable Unicode, which covers terminal escapes, bidi controls,
zero-width characters, and soft hyphens. JSON keeps the validated label as
written. Tables and the TUI sanitize it again and clip it to 32 terminal
columns, with an ellipsis when it's cut.

### Address and scope normalization

Kickoutchi turns IPv4-mapped IPv6 addresses into IPv4, so `::ffff:127.0.0.1`
and `127.0.0.1` are the same selector, and neither spelling can take a
`scope_id`. An exact IPv4 selector has no scope.
An exact IPv6 selector without `scope_id` matches only an observed unscoped IPv6
endpoint; one with `scope_id` matches only that interface index.

Only the Windows collector reports IPv6 interface scope. Linux and macOS report
it as unavailable, so exact IPv6 selectors, unscoped ones included, never match
their IPv6 rows. A wildcard selector
does not inspect address or scope and is the portable choice when protocol and
port alone identify the service.

### Duplicate and resolution rules

Kickoutchi checks for duplicate selectors after normalizing addresses:

- Two wildcard selectors with the same protocol and port are duplicates.
- Two exact selectors with the same normalized protocol, address, port, and IPv6
  scope are duplicates.
- So IPv4 and its IPv4-mapped IPv6 spelling are duplicates.
- TCP and UDP selectors, different ports, different exact addresses, and
  different IPv6 scope IDs remain distinct.

A duplicate is an error; file order never breaks a tie.

To find a row's label, Kickoutchi first looks for an exact selector for the
normalized endpoint. If none matches, it uses the wildcard selector with the
same protocol and port. So an exact selector always wins over its wildcard
fallback, wherever each sits in the file.

Once you configure any selector, CLI tables and wide enough TUI tables show a
`LABEL` column, even when no current row has a label.
Labels also appear in legacy list JSON, snapshot JSON, watch output, plain
search, and `label:` filters.

## Filter syntax

`list --filter TEXT`, TUI search, and `watch --filter TEXT` share one parser.
The filter expression is at most 256 UTF-8 bytes. Exactly 256 bytes is accepted;
257 bytes is rejected. The TUI stops accepting characters at the limit; the
CLI reports invalid arguments.

The parser splits on Unicode whitespace. There is no quoting or escaping layer:

```sh
kick list --filter 'proto:tcp scope:loopback node'
```

This expression has three terms, and every term must match. Repeating a field
also means AND, so contradictory exact terms match nothing. `list --port`,
`list --process`, `hide_system_processes`, and every `--filter` term combine
the same way. Within the `--port` selector, any requested port matches.
For example, `kick list --port 80,443 --port 8080 --filter proto:tcp` shows
TCP rows for those three ports from a single snapshot.

If the text before a token's first colon is a known field name, the token is a
structured term and must be valid. A token without a colon is plain search. An
unrecognized `name:value` token is also plain search using the entire token, so
`localhost:3000` and `future:value` search for that literal text. The exception is a lowercase name close to a recognized field — within one edit
for names up to four characters and within two edits for longer names:
`prot:tcp` or `lable:web` is rejected with a suggestion (`proto`, `label`)
instead of silently searching for text that will never match, while short
colon-prefixed searches like `api:8080` or `pro:tcp` remain plain searches.

Known field names are reserved. Using one a command doesn't support, such as
`state:` on `list`, is an invalid-arguments error rather than a plain search.
The CLI checks this before it collects anything.

### Capability matrix

| Selector or field | `list` | TUI | `watch` | Meaning |
| --- | :---: | :---: | :---: | --- |
| Plain term | Yes | Yes | Yes | Case-insensitive substring search across the command's searchable facts. |
| `pid:` | Yes | Yes | Yes | Exact owner PID. |
| `port:` | Yes | Yes | Yes | Exact endpoint port. |
| `proto:` | Yes | Yes | Yes | Exact TCP or UDP protocol. |
| `scope:` | Yes | Yes | Yes | Exact derived bind scope. |
| `protected:` | Yes | Yes | Yes | Exact protection classification. |
| `parent:` | Yes | Yes | Yes | Parent PID substring or parent process-name substring. |
| `label:` | Yes | Yes | Yes | Label substring. |
| `address:` | Yes | Yes | Yes | Exact normalized literal IP address across IPv6 scopes. |
| `scope_id:` | Yes | Yes | Yes | Exact nonzero IPv6 interface index. |
| `family:` | Yes | Yes | Yes | Normalized IPv4 or IPv6 family. |
| `state:` | Error | Error | Yes | Exact full socket state. Reserved but unsupported by list/TUI. |
| `list --port` | Yes | No | No | One or more exact ports in `1..=65535`, repeated or comma-separated. |
| `list --process` | Yes | No | No | Separate case-insensitive process-name substring selector. |
| `watch --tcp`, `--udp` | No | No | Yes | Protocol selectors; neither means both, and both may be supplied. |
| `watch --address`, `--scope-id`, `--port` | No | No | Yes | Endpoint selectors applied before filter terms. |

The TUI uses list capabilities because it displays only listening TCP and bound
UDP legacy rows. `watch` filters the complete native socket-state snapshot.
`why` uses exact endpoint arguments and has no general filter expression.

### Structured fields and values

| Field | Accepted value | Match behavior |
| --- | --- | --- |
| `pid:` | Decimal `u32`, `0..=4294967295` | Exact owner PID. |
| `port:` | Decimal `u16`, `1..=65535` | Exact nonzero port. Port zero is rejected rather than treated as an always-empty query. |
| `proto:` | `tcp` or `udp`, ASCII case-insensitive | Exact protocol. |
| `scope:` | `public`, `local`, or `loopback`, ASCII case-insensitive | Exact derived bind scope. Unspecified addresses are `public`, loopback addresses are `loopback`, and other concrete local addresses are `local`. |
| `protected:` | `true` or `false`, ASCII case-insensitive | Exact policy classification using the merged protected-name list. |
| `parent:` | Any nonempty text | Case-normalized substring of the decimal parent PID or parent process name. |
| `label:` | Any nonempty text | Case-normalized substring of the resolved endpoint label. |
| `address:` | Literal IPv4/IPv6 address, at most 64 bytes | Exact normalized address. IPv4-mapped IPv6 input and observations normalize to IPv4. `%zone` text is invalid. |
| `scope_id:` | Decimal integer `1..=4294967295` | Exact IPv6 interface index. It cannot be combined with `family:ipv4` or an IPv4 `address:` term. |
| `family:` | `ipv4` or `ipv6`, ASCII case-insensitive | Exact family after IPv4-mapped IPv6 normalization. |
| `state:` | One exact lowercase state name listed below | Exact state; watch only. |

Empty structured values are invalid where text is required. Invalid values are
errors rather than no-match results. `scope_id:` plus `family:ipv4` or an IPv4
`address:` is a contradictory request and is rejected explicitly. Other
contradictions, such as `proto:tcp proto:udp`, are valid AND expressions that
match nothing.

The complete `state:` vocabulary is:

```text
listen
bound
closed
syn_sent
syn_received
established
fin_wait1
fin_wait2
close_wait
closing
last_ack
time_wait
delete_tcb
new_syn_received
unknown
```

These names are case-sensitive and must be lowercase. `bound` is the portable
UDP state. `unknown` matches any retained unknown native TCP state regardless of
its numeric native code.

### Normalization and case behavior

Plain terms, `parent:` values, `label:` values, process names, parent names,
paths, command lines where available, and labels are normalized with Unicode
lowercasing before substring comparison. Numeric, protocol, state, scope, and
address display facts use their canonical text; plain matching against those
facts is ASCII case-insensitive or against already lowercase text. Structured
`proto:`, `scope:`, `protected:`, and `family:` values accept ASCII case
variants. Structured `state:` values do not.

IP comparisons are exact after parsing and IPv4-mapped normalization, not text
substrings. Structured numeric fields are exact, except `parent:`, which is
intentionally a substring search over both parent PID text and parent name.

### Plain-search fields

For list and TUI rows, each plain term can match any of:

- local port or owner PID;
- local address, `address:port`, `[address]:port`, or, when the interface index
  is known, scoped `[address%scope]:port` text;
- protocol, visible legacy state (`listen` or `bound`), or bind scope;
- resolved label;
- process name, executable path, or complete bounded command line;
- parent PID or parent process name.

The separate `list --process TEXT` option searches only process names, using a
case-insensitive substring, and excludes rows with no process name. `TEXT` must
be nonempty. An empty substring matches every name, so it would reduce the
result to "rows whose process name was readable" rather than filter it; that is
rejected as an invalid argument (exit `2`). Whitespace is accepted, because a
space is a legitimate substring of a process title.

Watch collects a different set of process details from `list` and the TUI.
Its plain search covers:

- endpoint port, address, unscoped and scoped endpoint text forms, protocol, full
  state, scope, and label;
- verified or unverified owner PID;
- available process name and executable path;
- parent PID and parent process name;
- the derived words `protected` or `unprotected` when protection can be
  determined.

Watch never collects or searches full command lines; `list` and the TUI do.
In return, watch plain search covers every socket state, where `list` and the
TUI only have `listen` and `bound`. It also matches the words `protected` and
`unprotected`, which `list` and the TUI don't search.

For a `list` or TUI row, missing metadata is simply a non-match. Watch keeps the
doubt instead: when owner or process details are unreadable, an owner-dependent
expression that might match becomes `indeterminate`, not false.

### Watch selectors and event semantics

Watch has endpoint selectors in addition to `--filter`:

| Option | Default | Validation and behavior |
| --- | --- | --- |
| `--tcp` | Both protocols when neither protocol flag is present | Include TCP. May be combined with `--udp`. |
| `--udp` | Both protocols when neither protocol flag is present | Include UDP. May be combined with `--tcp`. |
| `--address ADDRESS` | Any address | Literal normalized IP address, at most 64 bytes, matched across IPv6 scopes. No hostname or `%zone`. |
| `--scope-id ID` | Any scope | `1..=4294967295`; requires one explicit IPv6 `--address` and narrows it to that interface index. |
| `--port PORT` | Any port | Exact nonzero port in `1..=65535`. |
| `--filter TEXT` | No terms | Shared expression, with watch capabilities. |

Every active watch selector and filter term must match. Endpoint terms must
match the socket. Owner terms (`pid:`, `parent:`, `protected:`, and the owner
parts of plain search) must all hold for the same owner; two different owners
can't each satisfy half of the expression. If at least one owner satisfies the
whole expression, the event matches. Incomplete ownership or metadata can make
the result indeterminate instead.

Baseline and bind events evaluate the current observation. Release events
evaluate the previous observation. A replacement event is retained when the
complete expression matches either its previous side or its current side. A
definite false result suppresses the endpoint event. A true result is emitted as
`matched`; an uncertainty-preserving result is emitted as `indeterminate` with
applicable evidence gaps. `kick watch --matched-only` suppresses
`indeterminate` events like definite non-matches, at the cost of hiding possible
matches behind unreadable facts. With no selector or filter, emitted endpoint
events use `not_applied`.

`collection_gap` records describe a failed poll, not an endpoint, so selectors
and filters never hide them.

Watch timing is command-local. `--interval` defaults to `1s` and accepts
`100ms..=60s`; `--duration`, when present, accepts `100ms..=7d`. A time token is
one unsigned integer immediately followed by `ms`, `s`, `m`, `h`, or `d`.

## Snapshot JSON mode

`kick list --snapshot-json` prints the full versioned network snapshot instead
of the legacy list rows. It can't be combined with:

- `--json`;
- `--port`;
- `--process`;
- `--filter`;
- `--sort`.

Combining them is an argument error, reported before collection. Global options
such as `--config` and `--refresh-interval` are allowed, although the refresh
value has no effect on a one-shot snapshot.

Snapshot mode ignores `hide_system_processes` and the list sort on purpose. It
skips list and TUI filtering and the listening-TCP/bound-UDP view, so it
includes system-owned sockets and sockets in every TCP state. Endpoint labels
still appear. A display preference should never remove evidence from the full
snapshot.

## Complete example

```toml
# TUI refresh and initial list/TUI presentation.
refresh_interval_seconds = 5
default_sort = "scope"
hide_system_processes = true

# Keep stronger force confirmation and add project-specific protected names.
confirm_force_kill = true
protected_processes = ["redis-server", "project-supervisor"]

# Exact development endpoint, preferred over the fallback below.
[[ports]]
protocol = "tcp"
address = "127.0.0.1"
port = 3000
label = "web dev"

[[ports]]
protocol = "tcp"
address = "*"
port = 3000
label = "web service"

[[ports]]
protocol = "udp"
address = "*"
port = 5353
label = "mDNS"
```

Example queries:

```sh
# File sort is scope; this invocation overrides it with process.
kick list --sort process

# TCP loopback rows whose label contains "web" and whose owner metadata
# contains "node" somewhere in the plain-search fields.
kick list --filter 'proto:tcp scope:loopback label:web node'

# Exact normalized IPv6 address and interface scope.
kick list --filter 'family:ipv6 address:fe80::1 scope_id:7'

# Full-state watch expression; all terms must hold.
kick watch --tcp --address 127.0.0.1 \
  --filter 'state:established parent:supervisor' --interval 500ms

# Complete evidence output: no list filters, sort, or system-row hiding apply.
kick list --snapshot-json
```

## Related documentation

- [Documentation index](README.md)
- [Security policy](../SECURITY.md), including sensitive labels and output
- [Structured output](structured-output.md)
- [Platform support and observation limits](platform-support.md)
