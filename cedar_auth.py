"""
Cedar authorization wrapper with a pluggable backend.

Provides:
  - CedarAuthorizer.is_authorized(principal, action, resource_id, resource_attrs) -> bool
  - CedarAuthorizer.get_list_filter(username) -> (sql_where, params, partial_eval_info)

Two backends are available, selected by the CEDAR_BACKEND env var:

  - "cedarpy" (default) - Cedar runs in-process via the `cedarpy` bindings, reading
    policies.cedar directly.
  - "cedar_agent" - Cedar runs out-of-process behind the cedar-agent HTTP service,
    which owns the policy set and is reached via POST /v1/is-authorized and
    POST /v1/get-filter.

Both backends build the same logical request (principal/action/resource/context)
and the same entity/attribute data; only how that data reaches Cedar differs. The
list filter is always derived via real Cedar partial evaluation: with the principal
known and the resource unknown, Cedar returns residual policies, which
ResidualToSQL (shared by both backends) translates into a SQL WHERE clause.
"""

import json
import os

CEDAR_BACKEND = os.environ.get("CEDAR_BACKEND", "cedarpy").strip().lower().replace("-", "_")

CEDAR_AGENT_URL = os.environ.get("CEDAR_AGENT_URL", "http://localhost:8080").rstrip("/")

# Authorization is an availability-critical dependency; keep the timeout tight so a
# hung agent surfaces as a 503 rather than stalling the request.
CEDAR_AGENT_TIMEOUT = float(os.environ.get("CEDAR_AGENT_TIMEOUT", "5"))

POLICY_FILE = os.path.join(os.path.dirname(__file__), "policies.cedar")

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
    "you are not allowed" (403). Only ever raised by the cedar_agent backend.
    """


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


def _build_entities(principal_id, resource_id=None, resource_attrs=None):
    """
    Shared by both backends: cedarpy sends this as its request-scoped entity
    store; cedar_agent uses it only to derive the requestor/resource attr bags
    each request actually needs (see CedarAgentBackend).
    """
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


def _list_filter_from_decision(username, decision, residuals, method, raw_partial_decision):
    """
    Shared by both backends: turn a decision ("Allow"/"Deny"/None) plus residuals
    into (sql_where, params, partial_eval_info).
    """
    if decision == "Allow":
        return "1=1", [], _info(username, method, raw_partial_decision, residuals, "TRUE (allow all)", [])
    if decision == "Deny":
        return "1=0", [], _info(username, method, raw_partial_decision, residuals, "FALSE (deny all)", [])

    # No decision: translate each residual permit policy to SQL, OR together
    translator = ResidualToSQL()
    clauses, params = [], []
    for policy_id, residual in residuals.items():
        translated = translator.policy_condition_to_sql(residual)
        if translated is True:
            return "1=1", [], _info(username, method, raw_partial_decision, residuals, "TRUE (allow all)", [])
        if translated is False:
            continue
        clauses.append(translated.clause)
        params.extend(translated.params)

    if not clauses:
        return "1=0", [], _info(username, method, raw_partial_decision, residuals, "FALSE (deny all)", [])

    sql_where = " OR ".join(clauses)
    return sql_where, params, _info(username, method, raw_partial_decision, residuals, sql_where, params)


def _info(username, method, raw_partial_decision, raw_residuals, sql_where, params):
    residual_expression = f'resource.owner == User::"{username}"'
    rendered_sql = sql_where
    for p in params:
        rendered_sql = rendered_sql.replace("?", f"'{p}'", 1)
    return {
        "method": method,
        "principal": f'User::"{username}"',
        "action": 'Action::"ListResources"',
        "unknown": "resource (unbound)",
        "cedar_policy_condition": "resource.owner == principal",
        "partial_decision": raw_partial_decision or "NoDecision",
        "residual_expression": residual_expression,
        "raw_residuals": raw_residuals,
        "sql_filter": rendered_sql,
        "sql_params": params,
        "note": (
            "Cedar partial evaluation ran with principal known and resource "
            f"unknown. The policy condition 'resource.owner == principal' reduced "
            f"to the residual '{residual_expression}', which was translated to "
            f"SQL: WHERE {rendered_sql}."
        ),
    }


class CedarPyBackend:
    """
    Cedar runs in-process via the `cedarpy` bindings (Rust Cedar engine), reading
    policies.cedar directly. This is the default backend: no external service,
    matches the original prototype's behavior exactly, including failing closed
    (returning False) on any error rather than raising.
    """

    def __init__(self):
        # Imported lazily so the cedar_agent backend doesn't require cedarpy to
        # be installed.
        from cedarpy import Decision, is_authorized, is_authorized_partial
        self._Decision = Decision
        self._is_authorized = is_authorized
        self._is_authorized_partial = is_authorized_partial
        with open(POLICY_FILE, "r") as f:
            self._policy_text = f.read()

    def is_authorized(self, principal: str, action: str, resource_id: str, resource_attrs: dict) -> bool:
        try:
            request = {
                "principal": f'User::"{principal}"',
                "action": f'Action::"{action}"',
                "resource": f'Resource::"{resource_id}"',
                "context": {},
            }
            entities = json.dumps(_build_entities(principal, resource_id, resource_attrs))
            result = self._is_authorized(request, self._policy_text, entities)
            return result.decision == self._Decision.Allow
        except Exception as e:
            print(f"[CedarPyBackend] Error during authorization: {e}")
            return False

    def get_allowed_columns(self, username: str):
        entities = json.dumps(_build_entities(username))
        allowed, decisions = [], {}
        for col in COLUMNS:
            try:
                request = {
                    "principal": f'User::"{username}"',
                    "action": 'Action::"ReadColumn"',
                    "resource": f'Column::"{col}"',
                    "context": {},
                }
                result = self._is_authorized(request, self._policy_text, entities)
                ok = result.decision == self._Decision.Allow
            except Exception as e:
                print(f"[CedarPyBackend] Column check error for '{col}': {e}")
                ok = False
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
        request = {
            "principal": f'User::"{username}"',
            "action": 'Action::"ListResources"',
            "context": {},
        }
        entities = json.dumps(_build_entities(username))

        result = self._is_authorized_partial(request, self._policy_text, entities)

        decision = None
        if result.decision == self._Decision.Allow:
            decision = "Allow"
        elif result.decision == self._Decision.Deny:
            decision = "Deny"

        method = "cedar_partial_evaluation (cedarpy is_authorized_partial)"
        return _list_filter_from_decision(
            username, decision, result.residuals, method, str(result.decision)
        )


class CedarAgentClient:
    """Thin HTTP client for cedar-agent's two endpoints."""

    def __init__(self, base_url=CEDAR_AGENT_URL, timeout=CEDAR_AGENT_TIMEOUT):
        # Imported lazily so the cedarpy backend doesn't require requests to be
        # installed.
        import requests
        self._requests = requests
        self.base_url = base_url
        self.timeout = timeout
        # A session keeps the connection alive across the calls a single request
        # makes (one batched column check, plus the list filter).
        self._session = requests.Session()

    def _post(self, path, payload):
        url = f"{self.base_url}{path}"
        try:
            response = self._session.post(url, json=payload, timeout=self.timeout)
        except self._requests.RequestException as e:
            raise CedarAgentUnavailable(f"cannot reach cedar-agent at {url}: {e}") from e

        if response.status_code != 200:
            raise CedarAgentUnavailable(
                f"cedar-agent {path} returned {response.status_code}: {response.text[:200]}"
            )
        try:
            return response.json()
        except ValueError as e:
            raise CedarAgentUnavailable(f"cedar-agent {path} returned non-JSON: {e}") from e

    def is_authorized(self, actions, requestor, resources, context=None):
        return self._post("/v1/is-authorized", {
            "actions": actions,
            "requestor": requestor,
            "resources": resources,
            "context": context or {},
        })

    def get_filter(self, actions, requestor, context=None):
        return self._post("/v1/get-filter", {
            "actions": actions,
            "requestor": requestor,
            "context": context or {},
        })


class CedarAgentBackend:
    """
    Cedar runs out-of-process behind the cedar-agent HTTP service, which owns the
    policy set. Unlike CedarPyBackend, errors are not swallowed into a silent
    deny - CedarAgentUnavailable propagates so the caller can distinguish
    "authorization unavailable" (503) from "you are not allowed" (403).
    """

    def __init__(self, client=None):
        self._client = client or CedarAgentClient()

    @staticmethod
    def _requestor(username):
        role = USERS.get(username)
        return {"type": "User", "id": username, "attr": ({"role": role} if role else {})}

    def is_authorized(self, principal: str, action: str, resource_id: str, resource_attrs: dict) -> bool:
        attrs = {}
        if resource_attrs and "owner" in resource_attrs:
            attrs["owner"] = {"__entity": {"type": "User", "id": resource_attrs["owner"]}}
        if resource_attrs:
            attrs.update({k: v for k, v in resource_attrs.items() if k != "owner"})

        result = self._client.is_authorized(
            actions=[action],
            requestor=self._requestor(principal),
            resources=[{"type": "Resource", "id": resource_id, "attr": attrs}],
        )
        return result["data"][0]["permissions"][action]["authorized"]

    def get_allowed_columns(self, username: str):
        # A single batched call covering every column, rather than one call per
        # column - this is what the matrix-shaped /v1/is-authorized was built for.
        resources = [
            {"type": "Column", "id": col, "attr": {"protected": protected}}
            for col, protected in COLUMNS.items()
        ]
        result = self._client.is_authorized(
            actions=["ReadColumn"],
            requestor=self._requestor(username),
            resources=resources,
        )

        allowed, decisions = [], {}
        for entry in result["data"]:
            ok = entry["permissions"]["ReadColumn"]["authorized"]
            decisions[entry["id"]] = "Allow" if ok else "Deny"
            if ok:
                allowed.append(entry["id"])

        column_info = {
            "principal": f'User::"{username}"',
            "role": USERS.get(username, "(unknown)"),
            "action": 'Action::"ReadColumn"',
            "allowed_columns": allowed,
            "denied_columns": [c for c in COLUMNS if c not in allowed],
            "decisions": decisions,
            "note": (
                "Column-level security: each column is a Cedar Column entity with a "
                "'protected' attribute. cedar-agent evaluated ReadColumn for every "
                f"column in one batched call, using the principal's role "
                f"('{USERS.get(username, '?')}')."
            ),
        }
        return allowed, column_info

    def get_list_filter(self, username: str):
        result = self._client.get_filter(
            actions=["ListResources"],
            requestor=self._requestor(username),
        )
        action_result = result["data"]["ListResources"]
        decision = action_result.get("decision")

        method = f"cedar_partial_evaluation (cedar-agent POST {CEDAR_AGENT_URL}/v1/get-filter)"
        return _list_filter_from_decision(
            username, decision, action_result.get("residuals", {}), method, decision
        )


_BACKENDS = {
    "cedarpy": CedarPyBackend,
    "cedar_agent": CedarAgentBackend,
}


class CedarAuthorizer:
    """
    Facade over the active Cedar backend. Which backend is used is controlled by
    the CEDAR_BACKEND env var ("cedarpy", the default, or "cedar_agent"); pass
    backend_name explicitly to override (e.g. in tests).
    """

    def __init__(self, backend_name=None):
        name = (backend_name or CEDAR_BACKEND)
        try:
            backend_cls = _BACKENDS[name]
        except KeyError:
            raise ValueError(
                f"Unknown CEDAR_BACKEND '{name}'; expected one of {sorted(_BACKENDS)}"
            ) from None
        self.backend_name = name
        self._backend = backend_cls()

    def is_authorized(self, principal: str, action: str, resource_id: str, resource_attrs: dict) -> bool:
        return self._backend.is_authorized(principal, action, resource_id, resource_attrs)

    def get_allowed_columns(self, username: str):
        return self._backend.get_allowed_columns(username)

    def get_list_filter(self, username: str):
        return self._backend.get_list_filter(username)
