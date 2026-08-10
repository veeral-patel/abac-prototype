# Cedar ABAC Prototype

A prototype demonstrating attribute-based access control (ABAC) with [AWS Cedar](https://www.cedarpolicy.com/) as the policy engine, enforcing **row-level** and **column-level** security over a simple Flask + SQLite resources API, with a demo UI.

## What it demonstrates

1. **Row-level security** — a user can only access a resource they own (`resource.owner == principal`), enforced by Cedar point checks on get/delete.
2. **Partial evaluation → SQL** — the list endpoint doesn't fetch-then-filter. It runs Cedar **partial evaluation** (principal known, resource unknown), takes the residual policy Cedar returns, and compiles it into a SQL `WHERE` clause so filtering happens in the database.
3. **Column-level security** — protected columns (`cost`, `internal_notes`) are visible based on the user's role, decided per-column by Cedar and pushed into the SQL `SELECT` list.

## Stack

- **Flask** — API + static UI hosting
- **SQLite** — resource storage
- **Cedar**, via a pluggable backend (see below):
  - **[cedarpy](https://pypi.org/project/cedarpy/)** (default) — in-process Rust bindings,
    reads `policies.cedar` directly
  - **[cedar-agent](../cedar-agent)** — Cedar runs **out-of-process** as an HTTP service
    (Spring Boot + cedar-java), called via `POST /v1/is-authorized` and `POST /v1/get-filter`
- Vanilla JS/HTML single-page demo UI

## Quick start

```bash
pip install -r requirements.txt
python app.py
# open http://localhost:5000
```

The database is created and seeded with 5 sample resources on first run. By default this
uses the **cedarpy** backend — no other service required.

### Using the cedar-agent backend

Set `CEDAR_BACKEND=cedar_agent` and start cedar-agent first, pointed at this repo so
`policies.cedar` stays the single source of truth:

```bash
cd ../cedar-agent
export JAVA_HOME=$PWD/.jdk/jdk-21.0.12+8/Contents/Home
./gradlew bootRun --args="--cedar.policies-dir=$(cd ../abac-prototype && pwd)"
# look for: Loaded 5 Cedar polic(ies)
```

```bash
CEDAR_BACKEND=cedar_agent python app.py
```

### Configuration

| Env var | Default | Meaning |
|---|---|---|
| `CEDAR_BACKEND` | `cedarpy` | `cedarpy` (in-process) or `cedar_agent` (HTTP service) |
| `CEDAR_AGENT_URL` | `http://localhost:8080` | Base URL of the cedar-agent service (`cedar_agent` backend only) |
| `CEDAR_AGENT_TIMEOUT` | `5` | Per-request timeout in seconds (`cedar_agent` backend only) |

Under the `cedar_agent` backend, an unreachable cedar-agent makes every authorized endpoint
return **503** ("Authorization service unavailable") — deliberately distinct from the **403**
Cedar returns when it actually denies. The `cedarpy` backend has no such failure mode: Cedar
runs in the same process.

## Demo users

Authentication is intentionally trivial: the `Authorization` header carries the username directly.

| User    | Role   | Sees protected columns          |
|---------|--------|---------------------------------|
| alice   | admin  | `cost` and `internal_notes`     |
| bob     | editor | `cost` only                     |
| charlie | viewer | neither                         |

Each user only ever sees rows they own, regardless of role.

## API

All endpoints require an `Authorization: <username>` header.

| Method | Path                  | Description |
|--------|-----------------------|-------------|
| GET    | `/api/resources`      | List resources the user can access (Cedar partial eval → SQL filter; columns masked by role). Response includes a `cedar_debug` block showing the residual expression, the generated SQL, and per-column decisions. |
| GET    | `/api/resources/<id>` | Get one resource. 403 if not the owner; response masked to readable columns. |
| POST   | `/api/resources`      | Create a resource (`{name, description, cost?, internal_notes?}`); the caller becomes the owner. |
| DELETE | `/api/resources/<id>` | Delete a resource. 403 if not the owner. |
| GET    | `/api/users`          | Demo helper: users and their roles for the UI dropdown. |

### Example

```bash
curl -H "Authorization: bob" http://localhost:5000/api/resources
# → bob's rows only, without internal_notes; cedar_debug shows:
#   residual:  resource.owner == User::"bob"
#   sql:       WHERE owner = 'bob'
#   select:    SELECT id, name, description, owner, created_at, cost
```

## How the Cedar integration works

### Policies (`policies.cedar`)

```cedar
// Row-level: owner-only access
permit(principal, action in [Action::"GetResource", Action::"DeleteResource",
                             Action::"ListResources"], resource)
when { resource.owner == principal };

// Anyone may create (they become the owner)
permit(principal, action == Action::"CreateResource", resource);

// Column-level: unprotected columns are readable by all
permit(principal, action == Action::"ReadColumn", resource)
when { !resource.protected };

// Admins read all protected columns; editors additionally read cost
permit(principal, action == Action::"ReadColumn", resource)
when { resource.protected && principal.role == "admin" };

permit(principal, action == Action::"ReadColumn", resource == Column::"cost")
when { principal.role == "editor" };
```

### Entity model

Every request is authorized against a `User`/`Resource`/`Column`/`Action` entity model
built on the fly in `cedar_auth.py` (`_build_entities`):

- `User::"<name>"` with a `role` attribute
- `Resource::"<id>"` with `owner` as a User entity reference
- `Column::"<name>"` with a `protected` boolean
- `Action::"..."` entities

How that data reaches Cedar depends on the backend: the `cedarpy` backend serializes the
whole entity store into each in-process call; the `cedar_agent` backend sends only the
principal's id/attrs and the resource(s) under test — cedar-agent has no entity store or
notion of `parents`, so entities never carry group membership, only attributes.

### Row filtering via partial evaluation

For `GET /api/resources`, `CedarAuthorizer.get_list_filter()` runs Cedar **partial
evaluation** with the resource left **unknown** (cedarpy's `is_authorized_partial`, or
cedar-agent's `POST /v1/get-filter`). Cedar returns residual policies — the parts it
couldn't resolve — as a JSON AST. The `ResidualToSQL` translator (shared by both backends,
since cedar-agent's residual format is identical to cedarpy's) walks that AST (`&&`, `||`,
`==`, attribute access on the unknown resource) and emits a parameterized WHERE clause:

```
policy:    resource.owner == principal
residual:  resource.owner == User::"bob"     (principal substituted)
SQL:       WHERE owner = ?   params: ["bob"]
```

Fully-resolved decisions short-circuit: `Allow` → `1=1`, `Deny` → `1=0`.

### Column masking

`CedarAuthorizer.get_allowed_columns()` asks Cedar `ReadColumn` for every column. The
allowed list becomes the `SELECT` column list, so protected values never leave the
database for unauthorized roles — get and create responses are masked the same way.

The two backends differ in how many Cedar calls this takes: `cedarpy` checks one column
per call (7 calls, in-process — no network cost). `cedar_agent` batches all 7 columns into
a single `POST /v1/is-authorized` request (its matrix-shaped API evaluates every action
against every resource in one call), so `GET /api/resources` costs 2 HTTP round trips
total (the batched column check, plus the row filter), over a shared keep-alive
`requests.Session`.

## UI

The demo page (`static/index.html`) lets you:

- Switch users (alice/bob/charlie) from a dropdown — the table re-renders with exactly the columns Cedar allows, with a chip bar showing visible vs 🔒 hidden columns
- Create, get, and delete resources — trying to touch another user's resource surfaces the 403 with Cedar's explanation
- Inspect the **Cedar debug panel**: the residual expression from partial evaluation, its SQL translation, per-column Allow/Deny decisions, and the final SQL query

## Project layout

```
app.py            Flask app: endpoints, SQLite, seeding/migration
cedar_auth.py     CedarPyBackend + CedarAgentBackend + CedarAuthorizer + ResidualToSQL
policies.cedar    Cedar policy set (row + column rules)
static/index.html Demo UI
```

## Caveats (it's a prototype)

- Authorization header is a bare username — no real authentication
- Users/roles and column metadata are hardcoded dicts in `cedar_auth.py`
- Column decisions are re-evaluated per request (cache per user+policy-version in real use)
- The residual→SQL translator supports the operators these policies produce (`&&`, `||`, `==`, attribute access), not the full Cedar language
- The `cedar_agent` backend has no way to express entity hierarchy (`principal in
  Group::"..."`) — cedar-agent's API carries attributes only, no parents
