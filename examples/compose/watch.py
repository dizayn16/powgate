"""Shows what powgate's gate is doing, once per second, until you press Ctrl+C.

powgate's admin API only answers inside powgate's own network namespace, so this has to
run there ("watch" in compose.yaml). With --json it prints the whole /status document
once and ends.
"""

import http.client
import json
import sys
import time


def read_status():
    connection = http.client.HTTPConnection("127.0.0.1", 9090, timeout=5)
    try:
        connection.request("GET", "/status")
        return json.load(connection.getresponse())
    finally:
        connection.close()


def describe(status):
    """The state of the gate in words."""
    if status["mode"] == "off":
        return "open: powgate is switched off (mode: off)"
    engine = status["global"]
    # The gate can close for single networks and stay open for everybody else.
    stopped = engine["sources"]["gated"]
    networks = "%d network%s" % (stopped, "" if stopped == 1 else "s")
    if status["mode"] == "observe":
        # Nobody has to solve a puzzle ("required" is 0), whatever powgate has found out.
        would = "leave it open"
        if engine["level"]:
            would = "close it: a puzzle of %d bits, then a pass" % engine["bits"]
        elif stopped:
            would = "close it for %s" % networks
        return "open: this is a dry run (mode: observe), auto would now %s" % would
    required = engine["required"]
    if required["level"]:
        return "closed: a puzzle of %d bits, then a pass" % required["bits"]
    if stopped:
        return "open, but closed for %s" % networks
    return "open"


def main():
    if sys.argv[1:] == ["--json"]:
        print(json.dumps(read_status(), indent=2))
        return
    if sys.argv[1:]:
        sys.exit("usage: watch.py [--json]")
    row = "{:>5}  {:>10}  {:>10}  {}"
    print(row.format("level", "requests/s", "stopped/s", "gate"), flush=True)
    while True:
        status = read_status()
        engine = status["global"]
        print(row.format(engine["level"], "%.1f" % engine["rps"], "%.1f" % engine["gated_per_sec"],
                         describe(status)), flush=True)
        time.sleep(1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except (OSError, http.client.HTTPException) as error:
        sys.exit("powgate does not answer: %s" % error)
