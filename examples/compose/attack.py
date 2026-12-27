"""The two attackers of the powgate demo. README.md explains what they show.

  flood   one client sends far more requests than any visitor would
  swarm   a hundred networks send a few requests each

This works against the demo and nothing else. The target cannot be chosen, and before
the attack starts, the other side has to prove that it is the demo's website.
"""

import collections
import http.client
import ipaddress
import itertools
import json
import socket
import sys
import threading
import time
import typing

DEMO_NETWORK = ipaddress.ip_network("10.213.0.0/16")  # all networks of compose.yaml
DEMO_NAME = "powgate compose demo"  # what the website (app/app.py) calls itself
PORT = 8080
CONNECTIONS = 32
TIMEOUT = 5  # seconds to wait for an answer


class Attack(typing.NamedTuple):
    host: str  # the container to attack: its name in compose.yaml
    rate: int  # requests per second, all clients together
    seconds: int
    clients: typing.List[str]  # made-up client addresses, if any
    headline: str


ATTACKS = {
    # Comes in through the front door like every visitor. Caddy tells powgate the real
    # address, so there is nothing to make up.
    "flood": Attack("caddy", 300, 30, [], "One client sends {rate} requests per second for {seconds} seconds."),
    # One address out of each of a hundred /24 networks. The range is reserved for
    # benchmarks (RFC 2544), so these are nobody's addresses. powgate only believes them
    # because powgate.yaml lists this container as a trusted proxy, which a real site
    # must never do. Caddy would ignore them, so this attack goes straight to powgate.
    "swarm": Attack(
        "powgate", 200, 45, ["198.18.%d.1" % n for n in range(100)],
        "{clients} networks send {rate} requests per second together, for {seconds} seconds.",
    ),
}

# What can happen to a request.
PAGE, PUZZLE, FAILED = "got the page", "got a puzzle", "failed"


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ATTACKS:
        sys.exit("usage: attack.py flood|swarm\n"
                 "The target cannot be chosen: this only attacks the demo it belongs to.")
    attack = ATTACKS[sys.argv[1]]
    address = find_demo(attack)
    print(attack.headline.format(rate=attack.rate, seconds=attack.seconds, clients=len(attack.clients)))
    print("This is what the attacker gets back, second by second:\n", flush=True)
    report(run(attack, address))


def find_demo(attack):
    """The address to attack. Ends the program unless it belongs to the demo."""
    try:
        address = socket.gethostbyname(attack.host)
    except OSError:
        refuse("there is no container called %s here. Start it with docker compose" % attack.host)
    if ipaddress.ip_address(address) not in DEMO_NETWORK:
        refuse("%s is at %s, outside the demo's network %s" % (attack.host, address, DEMO_NETWORK))
    connection = http.client.HTTPConnection(address, PORT, timeout=TIMEOUT)
    client = attack.clients[0] if attack.clients else None
    try:
        # This path is never challenged (see "routes" in powgate.yaml).
        status, body = get(connection, "/healthz", client)
        own_address = connection.sock.getsockname()[0]
        answer = json.loads(body) if status == 200 else {}
        is_demo = answer.get("demo") == DEMO_NAME
    except (OSError, http.client.HTTPException, ValueError, AttributeError) as error:
        refuse("%s does not answer like the demo's website (%s)" % (attack.host, error))
    if not is_demo:
        refuse("%s is not the demo's website" % attack.host)
    # Each attack stands or falls with the address that powgate sees.
    expected = client or own_address
    if answer.get("client") != expected:
        refuse("powgate takes this client for %s instead of %s. Check that the addresses in compose.yaml "
               "and trusted_proxies in powgate.yaml still match" % (answer.get("client"), expected))
    connection.close()
    return address


def refuse(reason):
    sys.exit("No attack: %s." % reason)


def get(connection, path, client):
    headers = {"Accept": "text/html", "User-Agent": "powgate-demo-attacker"}
    if client:
        headers["X-Forwarded-For"] = client
    connection.request("GET", path, headers=headers)
    response = connection.getresponse()
    return response.status, response.read()


def run(attack, address):
    """Attacks, and yields what happened to the requests of each second."""
    results = [collections.Counter() for _ in range(attack.seconds + 1)]
    lock = threading.Lock()
    numbers = itertools.count()
    start = time.monotonic()

    def send_requests():
        connection = http.client.HTTPConnection(address, PORT, timeout=TIMEOUT)
        while True:
            # Every request has its place in the timetable, and the made-up clients take
            # turns, so each of them sends evenly.
            number = next(numbers)
            due = number / attack.rate
            time.sleep(max(0, start + due - time.monotonic()))
            if max(due, time.monotonic() - start) >= attack.seconds:
                connection.close()
                return  # the time is up, even if requests are left
            client = attack.clients[number % len(attack.clients)] if attack.clients else None
            try:
                status, _ = get(connection, "/", client)
                result = {200: PAGE, 503: PUZZLE, 429: PUZZLE}.get(status, FAILED)
            except (OSError, http.client.HTTPException):
                connection.close()  # the next request opens a new one
                result = FAILED
            with lock:
                results[min(int(time.monotonic() - start), attack.seconds)][result] += 1

    threads = [threading.Thread(target=send_requests, daemon=True) for _ in range(CONNECTIONS)]
    for thread in threads:
        thread.start()
    for second in range(attack.seconds):
        time.sleep(max(0, start + second + 1.05 - time.monotonic()))
        yield results[second]
    for thread in threads:
        thread.join()
    yield results[attack.seconds]  # answers that came after the last second


def report(seconds):
    row = "{:>6}  {:>8}  {:>12}  {:>12}  {:>6}"
    print(row.format("second", "requests", PAGE, PUZZLE, FAILED), flush=True)
    total = collections.Counter()
    for number, result in enumerate(seconds, start=1):
        total += result
        if result:
            print(row.format(number, sum(result.values()), result[PAGE], result[PUZZLE], result[FAILED]), flush=True)
    print("\nThe attack is over: %d of %d requests got the page." % (total[PAGE], sum(total.values())))
    print("powgate answered %d with a puzzle, so they never reached the website." % total[PUZZLE]
          if total[PUZZLE] else "powgate stopped none of them.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nStopped.")
