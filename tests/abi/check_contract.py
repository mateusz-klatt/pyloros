"""Check the public constants and replay synthetic traces against a reference model."""

import json
from pathlib import Path
import re

HERE = Path(__file__).resolve().parent
HEADER = HERE.parents[1] / "include/pyloros/pyloros.h"
HTTP = {
    "422": "PROFILE_DENIED", "422-unversioned": "REMOTE_ERROR",
    "409": "BUSY", "426": "PROTOCOL_MISMATCH", "500": "REMOTE_ERROR",
    "502": "SIGNING_FAILED", "503": "UNAVAILABLE", "504": "TIMEOUT",
}
NETWORK = {"connect": "UNREACHABLE", "ca": "TLS_ERROR", "san": "TLS_ERROR"}
PROXY = {"no-profile-support": "PROTOCOL_MISMATCH"}
BAD_INPUT = {
    **dict.fromkeys(("no-keys", "too-many-keys", "duplicate-key", "malformed-key",
                     "unknown-profile-key"), "E_KEY"),
    **dict.fromkeys(("empty-account", "long-account", "embedded-nul", "malformed-utf8", "null-buffer",
                     "timeout-99", "timeout-60001", "nonzero-reserved"), "E_ARGUMENT"),
    **dict.fromkeys(("empty-policy", "unknown-policy-bit", "no-eligible-key"), "E_POLICY"),
    "short-struct": "E_ABI",
    "saturated-pool": "E_CAPACITY",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Attempt:
    """Abstract state visible to a client. No crypto, sockets or managed runtimes."""

    def __init__(self, options, profile):
        self.keys = (profile,) * options["key_count"]
        self.early = False
        configured = options["config_ms"]
        self.deadline = min(configured, options["requested_ms"] or configured)
        self.now = options["clock_ms"]
        self.state = "PENDING"
        self.reserved = False
        self.fetched = False
        self.acknowledged = False
        self.buffered = None
        self.released = False
        self.client_released = False
        self.held = False

    @property
    def resolved(self):
        return self.state not in ("PENDING", "PROMPT")

    def finish(self, result):
        self.state = result
        self.buffered = None

    def proof(self, value):
        if not self.reserved or self.buffered is not None:
            self.finish("PROTOCOL_ERROR")
        elif not self.acknowledged:
            self.early = True
            self.buffered = value
        elif value == "other":
            self.finish("NOT_VERIFIED")
        elif value == "outside-policy":
            self.finish("PROFILE_DENIED")
        elif value == "trailing":
            self.finish("PROTOCOL_ERROR")
        else:
            require(value.isdecimal() and int(value) < len(self.keys), "invalid fixture index")
            self.finish(f"VERIFIED:{value}")

    def event(self, op, arg):
        if op == "at":
            require(int(arg) >= self.now, "clock moved backwards")
            self.now = int(arg)
            if not self.resolved and self.now >= self.deadline:
                self.finish("PROMPT_NOT_SHOWN" if self.state == "PROMPT" else "TIMEOUT")
        elif op == "dns_hold":
            self.held = True
        elif op == "dns_resume":
            require(self.held, "resolver was not held")
            self.held = False
        elif op == "no_token_io":
            require(self.state in ("PROFILE_DENIED", "PROTOCOL_MISMATCH") and not self.reserved,
                    "unexpected reservation")
        elif op == "mutate_inputs":
            pass  # The snapshot is independent of the caller's original buffers.
        elif op in ("http102", "http102_short", "http102_bad"):
            if self.resolved:
                return
            if self.reserved or op == "http102_bad":
                self.finish("PROTOCOL_ERROR")
            else:
                self.reserved = True
                self.state = "PROMPT"
                if op == "http102_short":
                    self.deadline = min(self.deadline, self.now + 5000)
        elif op == "proof":
            if not self.resolved:
                self.proof(arg)
        elif op in ("http", "net", "proxy"):
            if not self.resolved:
                if op == "http" and arg == "403":
                    self.finish("REJECTED" if self.reserved else "HOST_DENIED")
                else:
                    self.finish({"http": HTTP, "net": NETWORK, "proxy": PROXY}[op][arg])
        else:
            raise ValueError(f"unknown event {op}")

    def call(self, op):
        if op == "client_release":
            if self.client_released:
                return "E_HANDLE"
            self.client_released = True
            return "OK"
        if op == "start_same":
            return "E_HANDLE" if self.client_released else "OK"
        if self.released:
            return "E_HANDLE"
        if op == "poll":
            if self.state.startswith("VERIFIED:"):
                profile = self.keys[int(self.state.split(":")[1])]
                return f"{self.state}:{profile}:{int(self.early)}"
            return self.state
        if op == "release":
            self.released = True
            if not self.resolved:
                self.finish("CANCELLED")
            return "OK"
        if self.resolved:
            return "E_RESOLVED"
        if op == "cancel":
            self.finish("CANCELLED")
        elif self.state != "PROMPT":
            return "E_NO_PROMPT"
        elif op == "get":
            self.fetched = True
        elif not self.fetched:
            return "E_NO_PROMPT"
        elif op == "ack_bad":
            return "E_PROMPT_ID"
        else:
            self.acknowledged = True
            self.state = "PENDING"
            if self.buffered is not None:
                saved, self.buffered = self.buffered, None
                self.proof(saved)
        return "OK"


def check_trace(trace, profile, data):
    constants = data["constants"]
    require(profile in data["profiles"], f"unknown profile {profile}")
    if "invalid_input" in trace:
        error = BAD_INPUT[trace["invalid_input"]]
        require(error in constants and trace["steps"] == [f"start:{error}", "no_io", "zero_handle"],
                "invalid start contract")
        return
    attempt = Attempt({**data["defaults"], **trace}, profile)
    for step in trace["steps"]:
        for token in step.split("+"):
            op, _, arg = token.partition(":")
            if op in ("poll", "get", "ack", "ack_bad", "cancel", "release",
                      "client_release", "start_same"):
                observed = attempt.call(op)
                require(observed.partition(":")[0] in constants, f"undeclared result {observed}")
                expected = arg or "OK"
                if op == "poll" and arg.startswith("VERIFIED:"):
                    expected += f":{profile}:{trace.get('result_flags', 0)}"
                require(observed == expected, f"{token} returned {observed}")
            else:
                attempt.event(op, arg)


def main():
    data = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    header = HEADER.read_text(encoding="utf-8")
    defines = re.findall(r"^#define PYLOROS_([A-Z_0-9]+)\s+\(?(-?\d+)\)?$", header, re.M)
    require({name: int(n) for name, n in defines} == data["constants"], "header constant drift")
    require(data["constants"]["RESULT_RESPONSE_BEFORE_ACK"] == 1, "result flag drift")
    require(data["abi"] == "1.0" and "PYLOROS_ABI_V1_0 UINT32_C(0x00010000)" in header,
            "ABI version drift")
    require([data["constants"][f"PROFILE_{p}"] for p in data["profiles"]] == [1, 2, 4],
            "profile mask drift")
    seen = set()
    runs = 0
    for case in data["traces"] + data["integration"]:
        require(case["id"] and case["id"] not in seen, f"duplicate or empty ID {case['id']}")
        seen.add(case["id"])
    for case in data["integration"]:
        require(case["fixture"] and case["expect"], case["id"])
    for trace in data["traces"]:
        profiles = trace.get("profiles", [data["defaults"]["profile"]])
        require(profiles and trace["steps"], trace["id"])
        for profile in profiles:
            try:
                check_trace(trace, profile, data)
            except (KeyError, ValueError) as error:
                raise ValueError(f"{trace['id']} / {profile}: {error}") from error
            runs += 1
    print(f"{runs} model runs from {len(data['traces'])} traces passed. "
          f"{len(data['integration'])} integration specifications checked for structure only.")


if __name__ == "__main__":
    main()
