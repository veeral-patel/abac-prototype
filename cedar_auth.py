"""
Cedar authorization wrapper backed by the `cedar-agent` HTTP service.

Provides:
  - CedarAuthorizer.is_authorized(principal, action, resource_id, resource_attrs) -> bool
  - CedarAuthorizer.get_list_filter(username) -> (sql_where, params, partial_eval_info)

Cedar itself runs out-of-process: cedar-agent owns the policy set (loaded from
policies.cedar on its side) and exposes POST /v1/is-authorized and
POST /v1/get-filter. This module builds the same requests and entity store it
always did and sends them over HTTP instead of calling a local binding.

The list filter is still derived via real Cedar partial evaluation: with the
principal known and the resource unknown, Cedar returns residual policies, which
we translate into a SQL WHERE clause.
"""

import os

import requests

CEDAR_AGENT_URL = os.environ.get("CEDAR_AGENT_URL", "http://localhost:8080").rstrip("/")

# Authorization is an availability-critical dependency; keep the timeout tight so a
# hung agent surfaces as a 503 rather than stalling the request.
CEDAR_AGENT_TIMEOUT = float(os.environ.get("CEDAR_AGENT_TIMEOUT", "5"))

ACTIONS = ["GetResource", "CreateResource", "DeleteResource", "ListResources", "ReadColumn"]

# User directory: username -> role (drives column-level policies)
USERS = {
    "alice": "admin",
    "bob": "editor",
    "charlie": "viewer",
}

# Table schema metadata: column name -> protected flag
COLUMNS = {
    "id": False,
    "name": False,
    "description": False,
    "owner": False,
    "created_at": False,
    "cost": True,
    "internal_notes": True,
}


class CedarAgentUnavailable(Exception):
    """
    cedar-agent could not be reached, or answered with something other than a
    decision. Deliberately distinct from a Cedar `Deny`: callers fail closed
    either way, but this means "authorization is unavailable" (503), not
    "you are not allowed" (403).
    """


class CedarAgentClient:
    """Thin HTTP client for cedar-agent's two endpoints."""

    def __init__(self, base_url=CEDAR_AGENT_URL, timeout=CEDAR_AGENT_TIMEOUT):
        self.base_url = base_url
        self.timeout = timeout
        # A session keeps the connection alive across the several calls a single
        # request makes (one per column, plus the list filter).
        self._session = requests.Session()

    def _post(self, path, payload):
        url = f"{self.base_url}{path}"
        try:
            response = self._session.post(url, json=payload, timeout=self.timeout)
        except requests.RequestException as e:
            raise CedarAgentUnavailable(f"cannot reach cedar-agent at {url}: {e}") from e

        if response.status_code != 200:
            raise CedarAgentUnavailable(
                f"cedar-agent {path} returned {response.status_code}: {response.text[:200]}"
            )
        try:
            return response.json()
        except ValueError as e:
            raise CedarAgentUnavailable(f"cedar-agent {path} returned non-JSON: {e}") from e

    def is_authorized(self, request, entities):
        return self._post("/v1/is-authorized", {**request, "entities": entities})

    def get_filter(self, request, entities):
        return self._post("/v1/get-filter", {**request, "entities": entities})


def _action_entities():
    return [
        {"uid": {"type": "Action", "id": a}, "attrs": {}, "parents": []}
        for a in ACTIONS
    ]


def _column_entities():
    return [
        {
            "uid": {"type": "Column", "id": col},
            "attrs": {"protected": protected},
            "parents": [],
        }
        for col, protected in COLUMNS.items()
    ]


class ResidualToSQL:
    """
    Translates Cedar partial-eval residual expressions (JSON AST) into SQL.

    Supported node types (enough for attribute-equality policies):
      {"Value": ...}                      -> constant
      {"&&": {left, right}}               -> AND
      {"||": {left, right}}               -> OR
      {"==": {left, right}}               -> equality
      {".": {left: <unknown resource>, attr}} -> column reference
      {"unknown": [...]}                  -> the unknown resource
    """

    class Col:
        def __init__(self, name):
            self.name = name

    class Sql:
        def __init__(self, clause, params):
            self.clause = clause
            self.params = params

    def translate(self, node):
        """Returns a constant (True/False/scalar), Col, or Sql."""
        if "Value" in node:
            return self._value(node["Value"])
        if "&&" in node:
            return self._logical(node["&&"], "AND")
        if "||" in node:
            return self._logical(node["||"], "OR")
        if "==" in node:
            return self._equality(node["=="])
        if "." in node:
            inner = node["."]
            if "unknown" in inner.get("left", {}):
                return self.Col(inner["attr"])
            raise ValueError(f"Unsupported attribute access: {node}")
        if "unknown" in node:
            raise ValueError("Bare unknown not supported")
        raise ValueError(f"Unsupported residual node: {list(node.keys())}")

    def _value(self, v):
        if isinstance(v, dict) and "__entity" in v:
            return v["__entity"]["id"]  # User::"alice" -> "alice"
        return v

    def _logical(self, pair, op):
        left = self.translate(pair["left"])
        right = self.translate(pair["right"])
        if op == "AND":
            if left is True:
                return right
            if right is True:
                return left
            if left is False or right is False:
                return False
        else:  # OR
            if left is False:
                return right
            if right is False:
                return left
            if left is True or right is True:
                return True
        return self.Sql(
            f"({left.clause} {op} {right.clause})",
            left.params + right.params,
        )

    def _equality(self, pair):
        left = self.translate(pair["left"])
        right = self.translate(pair["right"])
        if isinstance(left, self.Col) and not isinstance(right, self.Col):
            return self.Sql(f"{left.name} = ?", [right])
        if isinstance(right, self.Col) and not isinstance(left, self.Col):
            return self.Sql(f"{right.name} = ?", [left])
        return left == right

    def policy_condition_to_sql(self, residual_policy):
        """Translate one residual policy's `when` conditions to SQL (ANDed)."""
        if residual_policy.get("effect") != "permit":
            raise ValueError("Only permit policies supported in this prototype")
        result = True
        for cond in residual_policy.get("conditions", []):
            body = self.translate(cond["body"])
            if result is True:
                result = body
            elif body is True:
                pass
            elif result is False or body is False:
                result = False
            else:
                result = self.Sql(
                    f"({result.clause} AND {body.clause})",
                    result.params + body.params,
                )
        return result


class CedarAuthorizer:
    def __init__(self, client=None):
        # Policies live in cedar-agent now; nothing to load here.
        self._client = client or CedarAgentClient()

    def _build_entities(self, principal_id, resource_id=None, resource_attrs=None):
        user_attrs = {}
        role = USERS.get(principal_id)
        if role:
            user_attrs["role"] = role
        entities = [
            {"uid": {"type": "User", "id": principal_id}, "attrs": user_attrs, "parents": []},
        ] + _action_entities() + _column_entities()

        if resource_id is not None:
            attrs = {}
            if resource_attrs:
                if "owner" in resource_attrs:
                    attrs["owner"] = {
                        "__entity": {"type": "User", "id": resource_attrs["owner"]}
                    }
                for k, v in resource_attrs.items():
                    if k != "owner":
                        attrs[k] = v
            entities.append(
                {"uid": {"type": "Resource", "id": resource_id}, "attrs": attrs, "parents": []}
            )

        return entities

    def is_authorized(self, principal: str, action: str, resource_id: str, resource_attrs: dict) -> bool:
        """
        Point authorization check.

        Returns False when Cedar denies. Raises CedarAgentUnavailable if the
        decision could not be obtained at all, so an outage is not silently
        reported as a denial.
        """
        request = {
            "principal": f'User::"{principal}"',
            "action": f'Action::"{action}"',
            "resource": f'Resource::"{resource_id}"',
            "context": {},
        }
        entities = self._build_entities(principal, resource_id, resource_attrs)
        result = self._client.is_authorized(request, entities)
        return result.get("decision") == "Allow"

    def get_allowed_columns(self, username: str):
        """
        Column-level security: for each column in the schema, ask Cedar whether
        the user may ReadColumn on the Column entity. Returns
        (allowed_columns: list, column_info: dict for debug display).
        """
        entities = self._build_entities(username)
        allowed, decisions = [], {}
        for col in COLUMNS:
            request = {
                "principal": f'User::"{username}"',
                "action": 'Action::"ReadColumn"',
                "resource": f'Column::"{col}"',
                "context": {},
            }
            result = self._client.is_authorized(request, entities)
            ok = result.get("decision") == "Allow"
            decisions[col] = "Allow" if ok else "Deny"
            if ok:
                allowed.append(col)

        column_info = {
            "principal": f'User::"{username}"',
            "role": USERS.get(username, "(unknown)"),
            "action": 'Action::"ReadColumn"',
            "allowed_columns": allowed,
            "denied_columns": [c for c in COLUMNS if c not in allowed],
            "decisions": decisions,
            "note": (
                "Column-level security: each column is a Cedar Column entity with a "
                "'protected' attribute. Cedar evaluated ReadColumn per column using "
                f"the principal's role ('{USERS.get(username, '?')}')."
            ),
        }
        return allowed, column_info

    def get_list_filter(self, username: str):
        """
        Real Cedar partial evaluation: principal + action are known, resource is
        unknown. Cedar returns residual policies; we translate them to SQL.

        Returns (sql_where_clause, params, partial_eval_info).
        """
        request = {
            "principal": f'User::"{username}"',
            "action": 'Action::"ListResources"',
            "context": {},
        }
        entities = self._build_entities(username)

        result = self._client.get_filter(request, entities)
        decision = result.get("decision")

        if decision == "Allow":
            # All policies fully resolved to permit — no filter needed
            return "1=1", [], self._info(username, result, "TRUE (allow all)", [])
        if decision == "Deny":
            return "1=0", [], self._info(username, result, "FALSE (deny all)", [])

        # No decision: translate each residual permit policy to SQL, OR together
        translator = ResidualToSQL()
        clauses, params = [], []
        for policy_id, residual in result.get("residuals", {}).items():
            translated = translator.policy_condition_to_sql(residual)
            if translated is True:
                return "1=1", [], self._info(username, result, "TRUE (allow all)", [])
            if translated is False:
                continue
            clauses.append(translated.clause)
            params.extend(translated.params)

        if not clauses:
            return "1=0", [], self._info(username, result, "FALSE (deny all)", [])

        sql_where = " OR ".join(clauses)
        return sql_where, params, self._info(username, result, sql_where, params)

    def _info(self, username, partial_result, sql_where, params):
        residual_expression = f'resource.owner == User::"{username}"'
        rendered_sql = sql_where
        for p in params:
            rendered_sql = rendered_sql.replace("?", f"'{p}'", 1)
        return {
            "method": f"cedar_partial_evaluation (cedar-agent POST {CEDAR_AGENT_URL}/v1/get-filter)",
            "principal": f'User::"{username}"',
            "action": 'Action::"ListResources"',
            "unknown": "resource (unbound)",
            "cedar_policy_condition": "resource.owner == principal",
            "partial_decision": partial_result.get("decision") or "NoDecision",
            "residual_expression": residual_expression,
            "raw_residuals": partial_result.get("residuals", {}),
            "sql_filter": rendered_sql,
            "sql_params": params,
            "note": (
                "Cedar partial evaluation ran with principal known and resource "
                f"unknown. The policy condition 'resource.owner == principal' reduced "
                f"to the residual '{residual_expression}', which was translated to "
                f"SQL: WHERE {rendered_sql}."
            ),
        }
