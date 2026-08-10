"""
Flask ABAC prototype using Cedar for authorization.
"""

import os
import sqlite3
import uuid
from datetime import datetime, timezone
from flask import Flask, request, jsonify, send_from_directory, g

from cedar_auth import CedarAgentUnavailable, CedarAuthorizer, USERS

# ---------------------------------------------------------------------------
# App setup
# ---------------------------------------------------------------------------

app = Flask(__name__, static_folder="static")

DB_PATH = os.path.join(os.path.dirname(__file__), "resources.db")
authorizer = CedarAuthorizer()
app.logger.info("Cedar backend: %s", authorizer.backend_name)


@app.errorhandler(CedarAgentUnavailable)
def handle_cedar_unavailable(e):
    """
    Cedar could not answer, so no request is authorized. This is deliberately a
    503 rather than a 403: nothing was denied, the policy engine is simply down.
    """
    app.logger.error("cedar-agent unavailable: %s", e)
    return jsonify({"error": "Authorization service unavailable", "detail": str(e)}), 503

# ---------------------------------------------------------------------------
# Database helpers
# ---------------------------------------------------------------------------

SAMPLE_RESOURCES = [
    ("alice-doc-1",   "Alice's Report",      "Q1 financial report",        "alice",   1200.50, "Board eyes only - acquisition target"),
    ("alice-doc-2",   "Alice's Roadmap",     "Product roadmap for 2026",   "alice",   800.00,  "Headcount plan attached"),
    ("bob-doc-1",     "Bob's Presentation",  "Sales deck for Q3",          "bob",     450.25,  "Discount floor is 22%"),
    ("bob-doc-2",     "Bob's Notes",         "Meeting notes from summit",  "bob",     0.0,     "Vendor pricing leaked in appendix"),
    ("charlie-doc-1", "Charlie's Budget",    "Annual department budget",   "charlie", 9999.99, "Contains unannounced org changes"),
]

def get_db():
    if "db" not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS resources (
            id             TEXT PRIMARY KEY,
            name           TEXT NOT NULL,
            description    TEXT,
            owner          TEXT NOT NULL,
            created_at     TEXT NOT NULL,
            cost           REAL,
            internal_notes TEXT
        )
    """)
    conn.commit()

    # Migrate older DBs missing the protected columns
    existing_cols = {r["name"] for r in cur.execute("PRAGMA table_info(resources)")}
    migrated = False
    if "cost" not in existing_cols:
        cur.execute("ALTER TABLE resources ADD COLUMN cost REAL")
        migrated = True
    if "internal_notes" not in existing_cols:
        cur.execute("ALTER TABLE resources ADD COLUMN internal_notes TEXT")
        migrated = True
    conn.commit()

    # Seed sample data only if table is empty
    count = cur.execute("SELECT COUNT(*) FROM resources").fetchone()[0]
    if count == 0:
        now = datetime.now(timezone.utc).isoformat()
        for res_id, name, desc, owner, cost, notes in SAMPLE_RESOURCES:
            cur.execute(
                "INSERT INTO resources (id, name, description, owner, created_at, cost, internal_notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (res_id, name, desc, owner, now, cost, notes)
            )
        conn.commit()
        print(f"[init_db] Seeded {len(SAMPLE_RESOURCES)} sample resources.")
    elif migrated:
        # Backfill protected columns on pre-existing seed rows
        for res_id, name, desc, owner, cost, notes in SAMPLE_RESOURCES:
            cur.execute(
                "UPDATE resources SET cost = ?, internal_notes = ? WHERE id = ? AND cost IS NULL",
                (cost, notes, res_id)
            )
        conn.commit()
        print("[init_db] Migrated: added cost/internal_notes columns and backfilled seeds.")

    conn.close()


def row_to_dict(row):
    return dict(row)


# ---------------------------------------------------------------------------
# Auth helper
# ---------------------------------------------------------------------------

def get_current_user():
    """Read username from Authorization header (plain token = username for demo)."""
    auth = request.headers.get("Authorization", "").strip()
    if not auth:
        return None
    # Accept "Bearer alice" or just "alice"
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return auth


def require_user():
    """Return (username, None) or (None, error_response)."""
    user = get_current_user()
    if not user:
        return None, (jsonify({"error": "Unauthorized: missing Authorization header"}), 401)
    return user, None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/users", methods=["GET"])
def list_users():
    """Demo helper: users and their roles for the UI dropdown."""
    return jsonify({"users": [{"username": u, "role": r} for u, r in USERS.items()]})


@app.route("/api/resources", methods=["GET"])
def list_resources():
    user, err = require_user()
    if err:
        return err

    sql_where, params, partial_eval_info = authorizer.get_list_filter(user)

    # Column-level security: push allowed columns into the SELECT itself
    allowed_columns, column_info = authorizer.get_allowed_columns(user)
    select_cols = ", ".join(allowed_columns) if allowed_columns else "id"

    db = get_db()
    rows = db.execute(
        f"SELECT {select_cols} FROM resources WHERE {sql_where} ORDER BY created_at DESC",
        params
    ).fetchall()

    resources = [row_to_dict(r) for r in rows]

    cedar_debug = {
        "principal": user,
        "partial_eval_residual": partial_eval_info.get("residual_expression"),
        "sql_filter": partial_eval_info.get("sql_filter"),
        "sql_select": f"SELECT {select_cols}",
        "method": partial_eval_info.get("method"),
        "note": partial_eval_info.get("note"),
        "column_security": column_info,
    }

    return jsonify({
        "resources": resources,
        "cedar_debug": cedar_debug,
        "_cedar_info": partial_eval_info,
    })


@app.route("/api/resources/<resource_id>", methods=["GET"])
def get_resource(resource_id):
    user, err = require_user()
    if err:
        return err

    db = get_db()
    row = db.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
    if row is None:
        return jsonify({"error": f"Resource '{resource_id}' not found"}), 404

    resource = row_to_dict(row)

    # check row level control
    allowed = authorizer.is_authorized(
        principal=user,
        action="GetResource",
        resource_id=resource_id,
        resource_attrs={"owner": resource["owner"]}
    )

    if not allowed:
        return jsonify({
            "error": "Forbidden",
            "detail": (
                f"Cedar denied GetResource: "
                f"User '{user}' does not own resource '{resource_id}' "
                f"(owner: '{resource['owner']}')"
            )
        }), 403

    # Column-level security: mask fields the user may not read
    allowed_columns, _ = authorizer.get_allowed_columns(user)
    masked = {k: v for k, v in resource.items() if k in allowed_columns}

    return jsonify(masked)


@app.route("/api/resources", methods=["POST"])
def create_resource():
    user, err = require_user()
    if err:
        return err

    body = request.get_json(silent=True) or {}
    name = (body.get("name") or "").strip()
    description = (body.get("description") or "").strip()
    internal_notes = (body.get("internal_notes") or "").strip() or None
    cost = body.get("cost")
    if cost is not None:
        try:
            cost = float(cost)
        except (TypeError, ValueError):
            return jsonify({"error": "Field 'cost' must be a number"}), 400

    if not name:
        return jsonify({"error": "Missing required field: name"}), 400

    resource_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).isoformat()

    # Cedar check for CreateResource — policy always permits this
    allowed = authorizer.is_authorized(
        principal=user,
        action="CreateResource",
        resource_id=resource_id,
        resource_attrs={"owner": user}
    )

    if not allowed:
        return jsonify({"error": "Forbidden", "detail": "Cedar denied CreateResource"}), 403

    db = get_db()
    db.execute(
        "INSERT INTO resources (id, name, description, owner, created_at, cost, internal_notes) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (resource_id, name, description, user, now, cost, internal_notes)
    )
    db.commit()

    created = {
        "id": resource_id,
        "name": name,
        "description": description,
        "owner": user,
        "created_at": now,
        "cost": cost,
        "internal_notes": internal_notes,
    }

    # Column-level security: mask the response to columns the user may read
    allowed_columns, _ = authorizer.get_allowed_columns(user)
    masked = {k: v for k, v in created.items() if k in allowed_columns}

    return jsonify(masked), 201


@app.route("/api/resources/<resource_id>", methods=["DELETE"])
def delete_resource(resource_id):
    user, err = require_user()
    if err:
        return err

    db = get_db()
    row = db.execute("SELECT * FROM resources WHERE id = ?", (resource_id,)).fetchone()
    if row is None:
        return jsonify({"error": f"Resource '{resource_id}' not found"}), 404

    resource = row_to_dict(row)

    allowed = authorizer.is_authorized(
        principal=user,
        action="DeleteResource",
        resource_id=resource_id,
        resource_attrs={"owner": resource["owner"]}
    )

    if not allowed:
        return jsonify({
            "error": "Forbidden",
            "detail": (
                f"Cedar denied DeleteResource: "
                f"User '{user}' does not own resource '{resource_id}' "
                f"(owner: '{resource['owner']}')"
            )
        }), 403

    db.execute("DELETE FROM resources WHERE id = ?", (resource_id,))
    db.commit()

    return jsonify({"deleted": resource_id})


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    init_db()
    app.run(debug=True, port=5000)
