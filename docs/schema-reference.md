# Schema Reference

`.env.schema` is a concise, diff-friendly contract for your environment variables. It uses a familiar `KEY=type modifiers` syntax so teams can review schema changes alongside `.env.example` in pull requests.

---

## Example `.env.schema`

```ini
# PostgreSQL connection string
DATABASE_URL=url required secret

# HTTP server port
PORT=port default(8080) min=1024 max=65535

LOG_LEVEL=enum(debug,info,warn,error) default(info)
MAX_RETRIES=int min=0 max=10 default(3)
RATE_LIMIT=float min=0.1 max=1000.0
ENABLE_METRICS=bool default(false)
SUPPORT_EMAIL=email required
API_KEY=regex(^sk_[a-zA-Z0-9]{24,}$) required secret
APP_NAME=string min=1 max=64 required
```

---

## Grammar (EBNF)

```ebnf
schema_file  = { comment_line | blank_line | rule_line } ;
comment_line = ws "#" text newline ;
rule_line    = key ws "=" ws type_spec { ws1 modifier } [ ws "#" inline_comment ] newline ;

type_spec    = "string"
             | "int"
             | "float"
             | "bool"
             | "url"
             | "email"
             | "port"
             | "enum(" value_list ")"
             | "regex(" pattern ")" ;

modifier     = "required"
             | "secret"
             | "default(" default_val ")"
             | "min=" number
             | "max=" number ;
```

Preceding `# ...` comment lines (or trailing inline `# ...` comments) are attached to the rule as its description and preserved when generating `.env.example`.

---

## Supported Types

| Type | Validation Rules | `min=` / `max=` Behavior | Example |
|---|---|---|---|
| `string` | Any valid UTF-8 string | Constrains Unicode rune length | `APP_NAME=string min=1 max=64 required` |
| `int` | Base-10 signed 64-bit integer (`strconv.ParseInt`) | Constrains numeric value | `MAX_WORKERS=int min=1 max=64 default(4)` |
| `float` | 64-bit IEEE-754 float (`strconv.ParseFloat`, rejects `NaN` / `Inf`) | Constrains numeric value | `RATE_LIMIT=float min=0.1 max=1000.0` |
| `bool` | Case-insensitive `true`, `false`, `1`, `0`, `yes`, `no`, `on`, `off` | Not applicable | `DEBUG=bool default(false)` |
| `port` | Integer in `[1, 65535]` | Further tightens numeric bounds | `PORT=port default(8080)` |
| `url` | Valid URL with non-empty scheme and host (or opaque path) | Not applicable | `DATABASE_URL=url required secret` |
| `email` | Bare RFC 5322 email address with domain dot check | Not applicable | `SUPPORT_EMAIL=email required` |
| `enum(a,b,c)` | Exact match against comma-separated allowed values | Not applicable | `APP_ENV=enum(development,staging,production) required` |
| `regex(pat)` | Matches Go RE2 regular expression (linear-time, ReDoS-safe) | Not applicable | `REGION=regex(^[a-z]{2}-[a-z]+-[0-9]$)` |

---

## Modifiers

### `required`

The variable must be present in `.env` and have a non-empty value.

- If `required` is set **without** `default(...)`, a missing or empty value produces an **error** finding.
- If `default(...)` is also set, the default satisfies the fallback contract while flagging missing overrides as informational/warning if applicable.

### `default(value)`

Declares the fallback value used when the variable is omitted. Used both during validation and when generating `.env.example` with `gen-example`.

```ini
PORT=port default(8080)
LOG_LEVEL=enum(debug,info,warn,error) default(info)
```

### `secret`

Marks a variable as sensitive. This enforces two guarantees:

1. **Guaranteed redaction**: Any diagnostic, diff, or validation error touching this variable passes its value through `model.RedactValue`—raw values are never printed.
2. **Example hygiene**: `gen-example` replaces `secret` fields with safe placeholder values instead of copying real values, and secret checks apply heightened scrutiny.

### `min=<number>` and `max=<number>`

Bounds numeric values for `int`, `float`, and `port`, or Unicode character length for `string`.

```ini
MAX_RETRIES=int min=0 max=10 default(3)
API_PREFIX=string min=1 max=32
```

---

## `.env` Parser Support

`dotenv-vet` validates `.env` files parsed with a dedicated line-aware state machine supporting:

- UTF-8 BOM stripping and both `LF` / `CRLF` line endings
- Blank lines and `#` comments (full-line and inline comments after whitespace)
- Optional `export KEY=VALUE` shell syntax
- Single quotes (`'...'`, literal, multiline), double quotes (`"..."`, escapes `\n`, `\r`, `\t`, `\"`, `\\`, `\$`, multiline, interpolation), and backticks (`` `...` ``, literal, multiline)
- Variable interpolation (`${VAR}`, `$VAR`, `${VAR:-default}`, `${VAR-default}`) with cycle detection
- Duplicate key detection (last-write-wins runtime semantics with warning diagnostics listing all duplicate lines)
