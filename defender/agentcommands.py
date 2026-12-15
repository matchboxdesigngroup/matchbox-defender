"""Run the dashboard's queued commands on this server.

Only `block`, `unblock` and `prune` exist, and their arguments are checked
here again against a fixed shape, so even a compromised dashboard cannot pass
`--force` (past never_block), `--config` or any other flag. Commands run
in-process through defender's own CLI with `--source dashboard`, never a
shell. Results are kept in the agent state until the dashboard acknowledges
them, and a command id is never run twice.
"""

import json

MAX_OUTPUT = 8000
KEEP_DONE = 200
VALUE_FLAGS = {"block": {"--ttl", "--reason"}, "unblock": {"--reason"}, "prune": set()}
BOOL_FLAGS = {"block": set(), "unblock": {"--pin"}, "prune": set()}
POSITIONALS = {"block": 2, "unblock": 2, "prune": 0}


class Refused(ValueError):
    pass


def check_args(action, args):
    if action not in POSITIONALS:
        raise Refused("unknown action %r" % action)
    if not isinstance(args, list) or not all(isinstance(a, str) for a in args):
        raise Refused("arguments must be a list of strings")
    positionals, i = [], 0
    while i < len(args):
        arg = args[i]
        if arg in VALUE_FLAGS[action]:
            if i + 1 >= len(args):
                raise Refused("%s needs a value" % arg)
            i += 2
            continue
        if arg in BOOL_FLAGS[action]:
            i += 1
            continue
        if arg.startswith("-"):
            raise Refused("flag %r is not allowed from the dashboard" % arg)
        positionals.append(arg)
        i += 1
    if len(positionals) != POSITIONALS[action]:
        raise Refused("%s takes %d arguments" % (action, POSITIONALS[action]))
    if positionals and not positionals[1].startswith("/"):
        raise Refused("path must start with /")
    return [action] + args + ["--source", "dashboard"]


def run_command(cmd):
    from defender.agent import run_cli_json
    try:
        argv = check_args(cmd.get("action"), cmd.get("args"))
    except Refused as exc:
        return {"id": cmd["id"], "exit_code": 1,
                "output": json.dumps({"error": "refused by the agent: %s" % exc})}
    code, payload = run_cli_json(argv)
    return {"id": cmd["id"], "exit_code": code if isinstance(code, int) else 1,
            "output": json.dumps(payload, sort_keys=True)[:MAX_OUTPUT]}


def _store(agent):
    return agent.state.setdefault("commands", {"done": {}, "unacked": []})


def response_handler(agent, response):
    cmds = response.get("commands") if isinstance(response, dict) else None
    if not isinstance(cmds, list):
        return
    store = _store(agent)
    for cmd in cmds:
        if not isinstance(cmd, dict) or not isinstance(cmd.get("id"), int):
            continue
        key = str(cmd["id"])
        if key not in store["done"]:
            # Recorded before it runs: if the agent dies mid-command, the id is
            # reported as interrupted rather than run a second time.
            store["done"][key] = {"id": cmd["id"], "exit_code": 1, "output": json.dumps(
                {"error": "the agent stopped while running this command; not re-run"})}
            agent.save_state()
            store["done"][key] = run_command(cmd)
            agent.save_state()
            agent.sync_soon = True
        if key not in store["unacked"]:
            store["unacked"].append(key)
    if len(store["done"]) > KEEP_DONE:
        for key in sorted(store["done"], key=int)[:-KEEP_DONE]:
            if key not in store["unacked"]:
                del store["done"][key]
    agent.save_state()


def payload_hook(agent, payload):
    store = _store(agent)
    keys = [k for k in store["unacked"] if k in store["done"]]
    if keys:
        payload["command_results"] = [store["done"][k] for k in keys]
    agent.pending_acks = keys


def after_sync(agent):
    acked = set(getattr(agent, "pending_acks", None) or ())
    if acked:
        store = _store(agent)
        store["unacked"] = [k for k in store["unacked"] if k not in acked]
    agent.pending_acks = []
