import json
import re


class Failure(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.body = {"error": {"code": code, "message": message}}


def invalid(message="The request does not match the required format."):
    raise Failure(422, "validation_failed", message)


def missing():
    raise Failure(404, "not_found", "The requested record was not found.")


def conflict(code, message):
    raise Failure(409, code, message)


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


def encoded(value):
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def decode(raw):
    def object_pairs(pairs):
        result = dict(pairs)
        if len(result) != len(pairs):
            invalid("JSON fields must be unique.")
        return result

    def constant(_value):
        invalid("JSON numbers must be finite.")

    try:
        return json.loads(raw, object_pairs_hook=object_pairs, parse_constant=constant)
    except (ValueError, RecursionError):
        invalid("The body must be valid JSON.")


def fields(value, required, optional=()):
    if type(value) is not dict or not set(required) <= value.keys() <= set(required) | set(optional):
        invalid()


def number(value, low, high=None):
    if type(value) is not int or value < low or (high is not None and value > high):
        invalid()
    return value


def matching(value, pattern):
    if type(value) is not str or not pattern.fullmatch(value):
        invalid()
    return value


def nonempty(value):
    if type(value) is not str or not value:
        invalid()
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        invalid()


def items(value, minimum=0, maximum=None):
    if type(value) is not list or len(value) < minimum or (maximum is not None and len(value) > maximum):
        invalid()
    return value


def distinct(values):
    if len(values) != len(set(values)):
        invalid()


def windows(value):
    for window in items(value, 1, 7):
        number(window, 0, 6)
    distinct(value)


def validate_reset(body):
    fields(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    teams = []
    tokens = [body["feed_token"], body["scanner_token"], body["ops_token"]]
    for team in items(body["teams"]):
        fields(team, ("team_id", "token"))
        teams.append(matching(team["team_id"], ID))
        tokens.append(team["token"])
    for token in tokens:
        nonempty(token)
    distinct(teams)
    distinct(tokens)
    deployments = []
    team_ids = set(teams)
    for deployment in items(body["deployments"]):
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        deployments.append(matching(deployment["deployment_id"], ID))
        if matching(deployment["team_id"], ID) not in team_ids:
            invalid()
        number(deployment["criticality"], 1, 5)
        windows(deployment["windows"])
    distinct(deployments)


def version_range(ecosystem, interval):
    from versions import checked_version

    fields(interval, ("introduced", "fixed"))
    start, end = interval["introduced"], interval["fixed"]
    introduced = checked_version(ecosystem, start) if start is not None else None
    fixed = checked_version(ecosystem, end) if end is not None else None
    if introduced is not None and fixed is not None and introduced >= fixed:
        invalid()


def advisory_ranges(name, value):
    for interval in items(value, 1, 10):
        version_range(name, interval)


def validate(action, body, advisory_ecosystem=None):
    from versions import checked_version, ecosystem

    if action in ("release", "yank"):
        optional = ("ecosystem", "requires") if action == "release" else ("ecosystem",)
        fields(body, ("day", "package", "version"), optional)
        name = ecosystem(body.get("ecosystem", "plain"))
        matching(body["package"], PACKAGE)
        checked_version(name, body["version"])
        if action == "release":
            packages = [body["package"]]
            for requirement in items(body.get("requires", []), maximum=10):
                fields(requirement, ("package", "range"))
                packages.append(matching(requirement["package"], PACKAGE))
                version_range(name, requirement["range"])
            distinct(packages)
    elif action == "publish":
        fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"), ("ecosystem",))
        name = ecosystem(body.get("ecosystem", "plain"))
        matching(body["advisory_id"], ID)
        matching(body["package"], PACKAGE)
        number(body["severity"], 0, 100)
        number(body["likelihood"], 0, 1000)
        advisory_ranges(name, body["ranges"])
    elif action == "amend":
        fields(body, ("day",), ("ranges", "severity"))
        if "ranges" in body:
            advisory_ranges(advisory_ecosystem, body["ranges"])
        if "severity" in body:
            number(body["severity"], 0, 100)
        if len(body) == 1:
            invalid()
    elif action == "exploit":
        fields(body, ("day",), ("since",))
        day = number(body["day"], 0)
        if "since" in body:
            number(body["since"], 0, day)
    elif action == "accept":
        fields(body, ("day", "until", "deployment_id", "advisory_id"))
        matching(body["deployment_id"], ID)
        matching(body["advisory_id"], ID)
        number(body["until"], number(body["day"], 0))
    elif action == "scan":
        fields(body, ("day", "packages"))
        packages = []
        for package in items(body["packages"]):
            fields(package, ("package", "version"), ("ecosystem",))
            name = ecosystem(package.get("ecosystem", "plain"))
            packages.append((name, matching(package["package"], PACKAGE)))
            checked_version(name, package["version"])
        distinct(packages)
    elif action == "change":
        fields(body, ("day",), ("criticality", "windows"))
        if len(body) == 1:
            invalid()
        if "criticality" in body:
            number(body["criticality"], 1, 5)
        if "windows" in body:
            windows(body["windows"])
    elif action == "token":
        fields(body, ("day", "token"), ("role", "team_id"))
        nonempty(body["token"])
        if ("role" in body) == ("team_id" in body):
            invalid()
        if "role" in body and body["role"] not in ("feed", "scanner"):
            invalid()
        if "team_id" in body:
            matching(body["team_id"], ID)
    elif action == "freeze":
        fields(body, ("deployment_id", "from", "until", "day"))
        matching(body["deployment_id"], ID)
        day = number(body["day"], 0)
        start = number(body["from"], day)
        number(body["until"], start)
    elif action == "plan":
        fields(body, ("day", "slots"))
        number(body["slots"], 0, 1000)
    else:
        fields(body, ("day",))
    number(body["day"], 0)
