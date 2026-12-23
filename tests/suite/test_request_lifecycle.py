"""Requests whose LDAP operation is cut off: the LDAP connection dies or the
request times out while it waits for an answer or for a free connection.

A request must not be left behind on a connection or in the waiting queue
once its operation ends one way or another: the pool of connections has to
stay consistent for the requests that follow (kvspb#62 #99 #104 #118 #132).

The LDAP server is reached through LdapProxy, which can hold its answers
and cut the connections. connections 1 keeps the pool easy to reason about.
"""

from __future__ import annotations

import base64
import os
import resource
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

import pytest
import requests

from conftest import ldap_server, protected_location, url_for
from fakeldap import BIND_REQUEST, SEARCH_DONE, FakeLdapServer, message, result, search_entry
from harness import ldap_sockets, nginx_version
from ldapdata import PEOPLE_DN, ROTATING_DN, ROTATING_SECRET, creds, password, rotating_service_password
from ldapproxy import LdapProxy

TIMEOUTS = """
connect_timeout 1s;
bind_timeout 1s;
reconnect_timeout 200ms;
request_timeout 1s;
"""


@pytest.fixture
def proxy() -> Iterator[LdapProxy]:
    proxy = LdapProxy()
    yield proxy
    proxy.close()


def start(nginx, proxy: LdapProxy, connections: int = 1):
    body = f"require valid_user;\nconnections {connections};{TIMEOUTS}"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)
    return server


def wait_until_ready(server, deadline: float = 5) -> None:
    """Wait until the pool has (re)connected and authenticates again."""
    end = time.monotonic() + deadline
    while time.monotonic() < end:
        try:
            if server.get(auth=creds("alice"), timeout=3).status_code == 200:
                return
        except requests.ConnectionError:
            pass
        time.sleep(0.1)
    pytest.fail("the LDAP connection pool did not become ready")


def status(server, uid: str = "alice", timeout: float = 5) -> int | None:
    """The status code, or None when nginx closed the connection without one."""
    try:
        return server.get(auth=creds(uid), timeout=timeout).status_code
    except requests.ConnectionError:
        return None


def test_request_in_flight_when_the_connection_dies_gets_an_answer(nginx, proxy):
    server = start(nginx, proxy)

    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold()
        future = pool.submit(status, server)
        time.sleep(0.3)
        started = time.monotonic()
        proxy.drop()
        proxy.release()
        result = future.result()
        elapsed = time.monotonic() - started

    # Not answered by the request_timeout (1 s) long after the failure, and
    # not with 401: a broken connection says nothing about the password.
    assert elapsed < 0.8, f"the request waited {elapsed:.1f} s for a dead connection"
    assert result == 503


def test_pool_stays_consistent_after_a_connection_died_under_a_request(nginx, proxy):
    server = start(nginx, proxy)

    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold()
        stuck = pool.submit(status, server)
        time.sleep(0.3)
        proxy.drop()
        proxy.release()
        stuck.result()

    wait_until_ready(server)
    # Several requests at once share the single connection one after another.
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda uid: status(server, uid), ["alice", "bob", "carol", "dave"] * 3))

    assert results == [200] * 12


def test_queued_local_failures_do_not_recurse_through_the_waiting_queue(nginx, proxy):
    # Every search fails locally before sending, then returns the connection
    # to the next waiter. An inline wake nests the entire queue on the C
    # stack. Bound the stack rather than needing thousands of clients.
    nginx.worker_connections = 1024
    proxy.hold()
    url = url_for("127.0.0.1", proxy.port).replace("?uid?", "?%29?")
    server = nginx.start(
        http=ldap_server(
            "bad_filter", "require valid_user; connections 1; bind_timeout 30s; request_timeout 30s;", url=url
        ),
        server=protected_location("bad_filter"),
    )
    (worker,) = server.worker_pids()
    _, hard = resource.prlimit(worker, resource.RLIMIT_STACK)
    resource.prlimit(worker, resource.RLIMIT_STACK, (256 * 1024, hard))
    clients = []
    token = base64.b64encode(b"alice:alice-secret").decode()
    request = f"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {token}\r\nConnection: close\r\n\r\n"
    try:
        for _ in range(512):
            client = socket.create_connection(("127.0.0.1", server.port), timeout=10)
            clients.append(client)
            client.sendall(request.encode())
        time.sleep(0.5)
        proxy.release()
        for client in clients:
            assert client.recv(4096).startswith(b"HTTP/1.1 401 ")
        assert "Bad search filter" in server.log()
    finally:
        proxy.release()
        for client in clients:
            client.close()


def test_waiting_requests_are_served_after_one_timed_out(nginx, proxy):
    server = start(nginx, proxy)

    with ThreadPoolExecutor(max_workers=8) as pool:
        # The first request takes the only connection and stays on it; the
        # next ones wait in the queue until it times out and frees it.
        proxy.hold()
        first = pool.submit(status, server)
        time.sleep(0.2)
        waiting = [pool.submit(status, server, uid) for uid in ["bob", "carol", "dave"]]
        time.sleep(0.2)
        proxy.release()

        assert first.result() in (200, 503)
        assert [w.result() for w in waiting] == [200, 200, 200]

    assert status(server) == 200


def test_waiter_that_leaves_before_it_runs_passes_the_connection_on(nginx, proxy):
    # The service bind answers while two requests wait for the connection.
    # The first waiter is woken through a posted event, and its client goes
    # away in the same batch of events, before that event runs: closing it
    # drops the event. The second waiter used to stay in the queue with the
    # connection free until its request_timeout.
    body = "require valid_user;\nconnections 1;\nbind_timeout 30s;\nrequest_timeout 5s;"
    proxy.hold()
    server = nginx.start(
        http=ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)),
        server=protected_location("proxied"),
    )
    end = time.monotonic() + 3
    while not proxy.sent and time.monotonic() < end:
        time.sleep(0.01)
    assert proxy.sent, "the service bind never arrived"
    (worker,) = server.worker_pids()

    token = base64.b64encode(f"alice:{password('alice')}".encode()).decode()
    first = socket.create_connection(("127.0.0.1", server.port))
    first.sendall(f"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {token}\r\n\r\n".encode())
    time.sleep(0.2)
    with ThreadPoolExecutor(max_workers=1) as pool:
        second = pool.submit(status, server, "bob", 10)
        time.sleep(0.2)
        started = time.monotonic()
        os.kill(worker, signal.SIGSTOP)
        try:
            proxy.release()
            time.sleep(0.2)
            first.close()
            time.sleep(0.2)
        finally:
            os.kill(worker, signal.SIGCONT)
        result = second.result()
        elapsed = time.monotonic() - started

    assert result == 200
    assert elapsed < 2, f"the second waiter got the free connection after {elapsed:.1f} s"


def test_request_queued_on_a_server_that_fails_to_come_up_fails_over(nginx, proxy):
    # The request arrives while the only connection of the first server is
    # still binding as binddn: it waits for it. The bind then times out and
    # the server has no connection left, so the next server decides at once
    # instead of after the request_timeout of the first one.
    body = (
        "require valid_user;\nconnections 1;\nbind_timeout 1s;\nrequest_timeout 5s;\nreconnect_timeout 30s;"
    )
    proxy.hold()
    http = ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)) + ldap_server("direct")
    server = nginx.start(http=http, server=protected_location("proxied direct"))
    end = time.monotonic() + 3
    while not proxy.sent and time.monotonic() < end:
        time.sleep(0.01)
    assert proxy.sent, "the service bind never arrived"

    started = time.monotonic()
    result = status(server, "alice", 10)
    elapsed = time.monotonic() - started

    assert result == 200
    assert elapsed < 2, f"the next server was asked after {elapsed:.1f} s"
    assert "Authentication timed out" not in server.log()
    # A server that does not answer the service bind is left alone until
    # the reconnect_timeout.
    time.sleep(0.3)
    assert proxy.connections == 1


def test_request_sent_on_by_a_failing_server_leaves_its_queue(nginx, proxy):
    # A request with a next server leaves the queue of the failing one; a
    # request of a location with that server only stays. Once the server is
    # up again, its connection goes to the request that stayed, not to the
    # one that left and waits on the next server.
    body = (
        "require valid_user;\nconnections 1;\nbind_timeout 1s;\nreconnect_timeout 300ms;\nrequest_timeout 5s;"
    )
    with LdapProxy() as held:
        held.hold_at(0x61, skip=1)
        proxy.hold()
        http = ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)) + ldap_server(
            "held", body, url=url_for("127.0.0.1", held.port)
        )
        locations = protected_location("proxied held", "/both/") + protected_location("proxied", "/only/")
        server = nginx.start(http=http, server=locations)
        end = time.monotonic() + 3
        while not proxy.sent and time.monotonic() < end:
            time.sleep(0.01)
        assert proxy.sent, "the service bind never arrived"

        with ThreadPoolExecutor(max_workers=2) as pool:
            moved = pool.submit(server.get, "/both/", auth=creds("alice"), timeout=10)
            time.sleep(0.2)
            started = time.monotonic()
            stayed = pool.submit(server.get, "/only/", auth=creds("bob"), timeout=10)
            # After the bind_timeout of the first connection: the next
            # connection binds.
            time.sleep(1.2)
            proxy.release()
            result = stayed.result().status_code
            elapsed = time.monotonic() - started
            held.release()
            moved.result()

    assert result == 200
    assert elapsed < 3, f"the request that stayed was served after {elapsed:.1f} s"


def wait_for(condition, what: str, deadline: float = 3) -> None:
    end = time.monotonic() + deadline
    while not condition():
        assert time.monotonic() < end, what
        time.sleep(0.01)


BIG_FILE = 16 * 1024 * 1024
BIG_LOCATION = "location = /big { root html; }\n"


def client_with_write_events(server) -> socket.socket:
    """A keep-alive connection whose write event stays registered: a response
    larger than the socket buffers made nginx wait for them once. From then
    on epoll reports it writable with whatever the client sends, which runs
    the phases of a request that waits in the access phase."""
    (server.prefix / "html" / "big").write_bytes(b"x" * BIG_FILE)
    client = socket.create_connection(("127.0.0.1", server.port), timeout=5)
    client.sendall(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
    time.sleep(0.5)
    # To the last byte: the next answer must not start with the rest of it.
    received = bytearray()
    while len(received.partition(b"\r\n\r\n")[2]) < BIG_FILE:
        received += client.recv(1 << 20)
    return client


def send_without_body(client: socket.socket, path: str, uid: str) -> None:
    """A request that announces a body of four bytes, none of them sent."""
    token = base64.b64encode(f"{uid}:{password(uid)}".encode()).decode()
    client.sendall(
        f"GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {token}\r\n"
        "Content-Length: 4\r\n\r\n".encode()
    )


@contextmanager
def stopped(pid: int) -> Iterator[None]:
    """Stop the worker, so that it finds what happens meanwhile in one batch
    of events, in that order."""
    os.kill(pid, signal.SIGSTOP)
    try:
        yield
        time.sleep(0.2)
    finally:
        os.kill(pid, signal.SIGCONT)


def test_queued_request_that_takes_the_connection_leaves_the_queue(nginx, proxy):
    # The phases of a queued request may run before it is woken, here when a
    # part of its body arrives between the wake of the oldest request being
    # posted and run. It takes the free connection, but used to stay in the
    # queue as well: once done, it was woken itself instead of the oldest
    # request, which waited for its request_timeout with the connection
    # free. The rest of the body is never sent, which keeps the request
    # alive after its answer: freeing it would wake the next one.
    body = "require valid_user;\nconnections 1;\nbind_timeout 30s;\nrequest_timeout 4s;"
    proxy.hold()
    server = nginx.start(
        http=ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)),
        server=BIG_LOCATION + protected_location("proxied"),
    )
    wait_for(lambda: proxy.sent, "the service bind never arrived")
    (worker,) = server.worker_pids()

    with ThreadPoolExecutor(max_workers=1) as pool, client_with_write_events(server) as client:
        oldest = pool.submit(status, server, "bob", 10)
        time.sleep(0.2)
        send_without_body(client, "/", "alice")
        time.sleep(0.2)
        started = time.monotonic()
        with stopped(worker):
            proxy.release()
            time.sleep(0.2)
            client.sendall(b"ab")
        assert client.recv(4096).startswith(b"HTTP/1.1 200 ")
        result = oldest.result()
        elapsed = time.monotonic() - started

    assert result == 200
    assert elapsed < 2, f"the oldest request got the free connection after {elapsed:.1f} s"


def test_failing_server_does_not_touch_a_request_that_went_on_to_the_next_one(nginx, proxy):
    # As above, but the request that took the connection goes on to the
    # second server and binds there as alice. Its stale entry in the queue
    # of the first server, once that one failed, sent it on to the third:
    # its connection to the second went back to the pool with the bind of
    # alice in flight, and the search of the next user was sent on it.
    body = (
        "require valid_user;\nconnections 1;\nbind_timeout 30s;\n"
        "request_timeout 20s;\nreconnect_timeout 300ms;"
    )
    only_bob = url_for("127.0.0.1", proxy.port).replace("(objectClass=inetOrgPerson)", "(uid=bob)")
    proxy.hold()
    with LdapProxy() as second:
        server = nginx.start(
            http=ldap_server("first", body, url=only_bob)
            + ldap_server("second", body, url=url_for("127.0.0.1", second.port))
            + ldap_server("third", body),
            server=BIG_LOCATION
            + protected_location("first", "/first/")
            + protected_location("second", "/second/")
            + protected_location("first second third", "/all/"),
        )
        wait_for(lambda: proxy.sent, "the service bind never arrived")
        assert server.get("/second/", auth=creds("bob"), timeout=5).status_code == 200
        (worker,) = server.worker_pids()
        second.hold_at(0x61)

        with ThreadPoolExecutor(max_workers=3) as pool, client_with_write_events(server) as client:
            for _ in range(2):
                pool.submit(server.get, "/first/", auth=creds("bob"), timeout=30)
                time.sleep(0.2)
            send_without_body(client, "/all/", "alice")
            time.sleep(0.2)
            with stopped(worker):
                proxy.release()
                time.sleep(0.2)
                # The first server says that it does not know alice, and
                # keeps the next request waiting for its search.
                proxy.hold_at(0x65, skip=1)
                client.sendall(b"ab")
            wait_for(lambda: second.is_holding, "alice never went on to the second server")
            proxy.refuse(after_request=True)
            proxy.drop()
            time.sleep(1)
            next_user = pool.submit(server.get, "/second/", auth=creds("carol"), timeout=30)
            time.sleep(0.5)
            shared = b"carol" in second.sent
            second.release()
            answer = client.recv(4096)
            result = next_user.result().status_code
            server.stop()

    assert not shared, "the search of carol was sent with the bind of alice in flight"
    assert answer.startswith(b"HTTP/1.1 200 ")
    assert result == 200


def test_requests_taken_from_the_queue_time_out_cleanly(nginx, proxy):
    # The server never answers and request_timeout is 1 s. A takes the only
    # connection; B and C wait. A's timeout hands the connection to B, D
    # arrives and waits, B's timeout hands it to C, C's to D. B and C left
    # the queue when they were woken: their timeouts must not remove them a
    # second time. In non-debug builds that relinked the queue to C, so C's
    # timeout woke C itself and finalized it twice, and D was never served.
    server = start(nginx, proxy)

    with ThreadPoolExecutor(max_workers=4) as pool, proxy.holding():
        pending = []
        for uid, delay in [("alice", 0.25), ("bob", 0.25), ("carol", 0.6), ("dave", 0)]:
            pending.append(pool.submit(status, server, uid, 10))
            time.sleep(delay)
        results = [p.result() for p in pending]

    assert results == [503] * 4
    assert server.log().count("Authentication timed out") == 4
    wait_until_ready(server)
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(lambda uid: status(server, uid), ["alice", "bob", "carol", "dave"])) == [200] * 4


def test_request_that_timed_out_in_the_queue_is_forgotten(nginx, proxy):
    # No connection is ever ready while the request waits: the server does
    # not answer the service bind. The request times out in the queue and
    # is freed; the connection that binds later must not wake it.
    body = f"require valid_user;\nconnections 1;{TIMEOUTS}"
    url = url_for("127.0.0.1", proxy.port)
    proxy.hold()
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))

    assert status(server, "bob") == 503
    proxy.release()
    wait_until_ready(server)


def abort_http1(server, uid: str, after: float) -> None:
    """Send a request and close the connection before the answer comes."""
    sock = socket.create_connection(("127.0.0.1", server.port))
    token = base64.b64encode(f"{uid}:{password(uid)}".encode()).decode()
    sock.sendall(f"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {token}\r\n\r\n".encode())
    time.sleep(after)
    sock.close()


def abort_http2(server, uid: str, after: float) -> None:
    """The same over HTTP/2: curl resets the stream and closes the connection."""
    subprocess.run(
        [
            "curl",
            "-s",
            "--http2-prior-knowledge",
            "--max-time",
            str(after),
            "-u",
            f"{uid}:{password(uid)}",
            server.url(),
        ],
        check=False,
    )


@pytest.mark.parametrize("abort", [abort_http1, abort_http2], ids=["http1", "http2"])
@pytest.mark.parametrize("where", ["in-flight", "queued"])
def test_client_that_goes_away_leaves_the_pool_usable(nginx, proxy, abort, where):
    # A client that leaves during LDAP I/O or while queued must not leave
    # stale pointers behind when the delayed answers finally arrive.
    if abort is abort_http2 and nginx_version() < (1, 25, 1):
        pytest.skip('"http2 on" needs nginx 1.25.1')
    body = f"require valid_user;\nconnections 1;{TIMEOUTS}"
    url = url_for("127.0.0.1", proxy.port)
    extra = "http2 on;\n" if abort is abort_http2 else ""
    server = nginx.start(
        http=ldap_server("proxied", body, url=url), server=extra + protected_location("proxied")
    )
    wait_until_ready(server)

    with ThreadPoolExecutor(max_workers=2) as pool:
        proxy.hold()
        blocker = pool.submit(status, server, "bob", 10) if where == "queued" else None
        time.sleep(0.1)
        abort(server, "alice", 0.3)
        proxy.release()
        if blocker is not None:
            blocker.result()

    # The aborted request is finished by its request_timeout at the latest.
    time.sleep(1.2)
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(lambda uid: status(server, uid), ["alice", "bob", "carol", "dave"])) == [200] * 4


@pytest.mark.parametrize("abort", [abort_http1, abort_http2], ids=["http1", "http2"])
@pytest.mark.parametrize("where", ["in-flight", "queued"])
@pytest.mark.parametrize(
    ("events", "unwatch"), [("epoll", False), ("poll", False), ("epoll", True), ("poll", True)]
)
def test_client_abort_is_cleaned_up_before_the_ldap_timeout(nginx, proxy, abort, where, events, unwatch):
    if abort is abort_http2 and nginx_version() < (1, 25, 1):
        pytest.skip('"http2 on" needs nginx 1.25.1')
    body = (
        f'require valid_user "uid=$remote_user,{PEOPLE_DN}";\nconnections 1;\n'
        "request_timeout 10s;\nbind_timeout 10s;"
    )
    extra = "http2 on;\n" if abort is abort_http2 else ""
    if unwatch:
        if abort is abort_http2:
            pytest.skip("HTTP/2 stream events are not registered with the socket event backend")
        extra += "test_unwatch_read on;\n"
    server = nginx.start(
        http=ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)),
        server=extra + protected_location("proxied"),
        events=f"use {events};",
    )
    wait_until_ready(server)
    since = server.log_size()
    proxy.sent.clear()

    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold()
        try:
            blocker = pool.submit(status, server, "bob", 15) if where == "queued" else None
            if blocker is not None:
                end = time.monotonic() + 2
                while b"uid=bob," not in proxy.sent and time.monotonic() < end:
                    time.sleep(0.01)
                assert b"uid=bob," in proxy.sent
            abort(server, "alice", 0.3)
            end = time.monotonic() + 2
            while "client prematurely closed connection" not in server.log(since) and time.monotonic() < end:
                time.sleep(0.01)
            assert "client prematurely closed connection" in server.log(since)
            if where == "in-flight":
                end = time.monotonic() + 2
                while proxy.connections == 1 and time.monotonic() < end:
                    time.sleep(0.01)
                assert proxy.connections == 2, "the aborted request still owns its LDAP connection"
        finally:
            proxy.release()
        if blocker is not None:
            assert blocker.result() == 200
            assert b"uid=alice," not in proxy.sent, "the aborted request was left in the queue"

    assert "Authentication timed out" not in server.log(since)
    wait_until_ready(server)


def abort_in_the_search(server, proxy: LdapProxy, abort=abort_http1) -> None:
    """Hold the server's answers and let a client go away under its search."""
    since = server.log_size()
    proxy.hold()
    abort(server, "alice", 0.3)
    wait_for(
        lambda: "client prematurely closed connection" in server.log(since),
        "nginx did not notice that the client went away",
    )


@pytest.mark.parametrize("abort", [abort_http1, abort_http2], ids=["http1", "http2"])
def test_search_of_a_client_that_went_away_keeps_its_connection(nginx, proxy, abort):
    # The search leaves nothing behind on the connection once it is
    # answered. Closing it instead made every aborted request, with any
    # login, cost a reconnect: a TCP and TLS handshake and a service bind.
    if abort is abort_http2 and nginx_version() < (1, 25, 1):
        pytest.skip('"http2 on" needs nginx 1.25.1')
    extra = "http2 on;\n" if abort is abort_http2 else ""
    body = "require valid_user;\nconnections 1;\nrequest_timeout 5s;"
    server = nginx.start(
        http=ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)),
        server=extra + protected_location("proxied"),
    )
    wait_until_ready(server)

    with ThreadPoolExecutor(max_workers=1) as pool:
        for _ in range(3):
            abort_in_the_search(server, proxy, abort)
            # Waits for the connection; the answer to the search of alice
            # must not be taken for its own.
            waiting = pool.submit(status, server, "bob")
            time.sleep(0.2)
            proxy.release()
            assert waiting.result() == 200

        abort_in_the_search(server, proxy, abort)
        proxy.release()

    # The timeout of the aborted requests ended with them, and the
    # connection is an idle one again.
    time.sleep(5)
    assert proxy.connections == 1
    proxy.drop()
    wait_for(lambda: "closed the idle connection" in server.log(), "the connection was not idle")
    assert "[error]" not in server.log()


class AnswersTheSearchInTwoParts(FakeLdapServer):
    """Sends the entry of a search at once and its result on finish()."""

    def __init__(self) -> None:
        super().__init__()
        self.searches: list[int] = []

    def answer_search(self, msgid: int, base: str) -> bytes | None:
        self.searches.append(msgid)
        return search_entry(msgid, f"uid=alice,{PEOPLE_DN}")

    def finish(self) -> None:
        self._clients[0].sendall(message(self.searches[-1], result(SEARCH_DONE, 0)))


def test_connection_of_a_client_that_went_away_waits_for_the_end_of_the_search(nginx):
    # An entry is not the end of the search: the connection serves the next
    # request only after the result.
    fake = AnswersTheSearchInTwoParts()
    try:
        server = nginx.start(
            http=ldap_server("parts", "require valid_user;\nconnections 1;", url=fake.url()),
            server=protected_location("parts"),
        )
        abort_http1(server, "alice", 0.5)
        assert len(fake.searches) == 1

        with ThreadPoolExecutor(max_workers=1) as pool:
            waiting = pool.submit(status, server, "bob")
            time.sleep(0.5)
            assert len(fake.searches) == 1, "the next search was sent before the end of the first"
            fake.finish()
            wait_for(lambda: len(fake.searches) == 2, "the next search was never sent")
            fake.finish()
            assert waiting.result() == 200
        assert fake.connections == 1
    finally:
        fake.close()


def test_client_that_goes_away_after_the_answer_to_its_search_keeps_the_connection(nginx, proxy):
    # The answer and the close of the client come in one batch of events:
    # the request is freed after its search is answered, before it goes on.
    server = start(nginx, proxy)
    (worker,) = server.worker_pids()
    token = base64.b64encode(f"alice:{password('alice')}".encode()).decode()
    proxy.hold()
    with socket.create_connection(("127.0.0.1", server.port)) as client:
        client.sendall(f"GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Basic {token}\r\n\r\n".encode())
        time.sleep(0.2)
        with stopped(worker):
            proxy.release()
            time.sleep(0.2)
            client.close()

    assert status(server, "bob") == 200
    assert proxy.connections == 1


def test_search_of_a_client_that_went_away_is_given_up_at_its_request_timeout(nginx, proxy):
    # A server that hangs must not keep the connection longer than it would
    # with the client still there, and it is replaced at once, as after any
    # request_timeout, not after reconnect_timeout.
    body = "require valid_user;\nconnections 1;\nreconnect_timeout 30s;\nrequest_timeout 2s;"
    server = nginx.start(
        http=ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)),
        server=protected_location("proxied"),
    )
    wait_until_ready(server)

    started = time.monotonic()
    abort_in_the_search(server, proxy)
    time.sleep(max(0, started + 1.5 - time.monotonic()))
    assert proxy.connections == 1, "the search was given up before the request_timeout"
    wait_for(lambda: proxy.connections == 2, "the connection was not replaced", deadline=1)

    proxy.release()
    wait_until_ready(server)


def test_connection_lost_under_the_search_of_a_client_that_went_away_counts_as_lost(nginx, proxy):
    # Nobody waits for the answer, but the server has no connection left:
    # the next request must go on to the next server at once.
    body = f"require valid_user;\nconnections 1;{TIMEOUTS}"
    http = ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)) + ldap_server("direct")
    server = nginx.start(http=http, server=protected_location("proxied direct"))
    wait_until_ready(server)

    abort_in_the_search(server, proxy)
    proxy.refuse(after_request=True)
    proxy.drop()
    time.sleep(0.5)

    assert status(server, "bob") == 200
    assert "Authentication timed out" not in server.log()


@pytest.mark.parametrize("retries", [0, 2])
def test_connection_dropped_by_the_server_is_reconnected_once(nginx, proxy, retries):
    # With max_down_retries the read handler used to connect again at once
    # through the freed nginx connection, besides the reconnect timer that
    # close_connection() had already set.
    body = f"require valid_user;\nconnections 1;\nmax_down_retries {retries};{TIMEOUTS}"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)
    assert proxy.connections == 1

    proxy.drop()
    time.sleep(1)

    assert proxy.connections == 2
    wait_until_ready(server)
    with ThreadPoolExecutor(max_workers=4) as pool:
        assert list(pool.map(lambda uid: status(server, uid), ["alice", "bob", "carol", "dave"])) == [200] * 4


def drop_under_a_request(server, proxy: LdapProxy) -> None:
    """Cut the connection while a request is in flight on it: a busy
    connection, unlike an idle one, is reconnected at once only through
    max_down_retries."""
    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold()
        stuck = pool.submit(status, server)
        time.sleep(0.2)
        proxy.drop()
        proxy.release()
        assert stuck.result() == 503


@pytest.mark.parametrize(("retries", "reconnected"), [(0, False), (1, True)])
def test_max_down_retries_reconnects_without_waiting(nginx, proxy, retries, reconnected):
    body = f"require valid_user;\nconnections 1;\nmax_down_retries {retries};\nreconnect_timeout 5s;"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)

    drop_under_a_request(server, proxy)
    time.sleep(0.5)

    assert (proxy.connections == 2) is reconnected


@pytest.mark.parametrize("retries", [1, 2])
def test_max_down_retries_does_not_loop_against_a_server_that_closes_at_once(nginx, proxy, retries):
    # The retry counter was reset on every connect, before the bind, so a
    # server that accepts and closes at once was reconnected in a busy loop.
    # Wait for the first bind bytes before closing so every retry fails in
    # LDAP I/O, not in connect() before the LDAP handle exists. It must make
    # exactly max_down_retries immediate attempts, then wait for reconnect_timeout.
    body = f"require valid_user;\nconnections 1;\nmax_down_retries {retries};\nreconnect_timeout 5s;"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)
    connections = proxy.connections

    proxy.refuse(after_request=True)
    drop_under_a_request(server, proxy)
    time.sleep(1)

    assert proxy.connections - connections == retries, server.log()


def test_keepalive_connection_works_after_a_timed_out_request(nginx, proxy):
    server = start(nginx, proxy)

    with requests.Session() as session:
        with proxy.holding():
            first = session.get(server.url(), auth=creds("alice"), timeout=5)
        wait_until_ready(server)
        second = session.get(server.url(), auth=creds("alice"), timeout=5)

    assert first.status_code == 503
    assert second.status_code == 200


@pytest.mark.parametrize(
    "auth", [("", "some-secret"), ("", "")], ids=["empty-login", "empty-login-and-password"]
)
def test_empty_login_is_rejected_without_asking_ldap(nginx, proxy, auth):
    server = start(nginx, proxy)

    with proxy.holding():
        response = server.get(auth=auth, timeout=5)

    assert response.status_code == 401
    assert response.headers["WWW-Authenticate"] == 'Basic realm="Restricted", charset="UTF-8"'


def test_connection_is_not_reused_when_the_rebind_fails(nginx):
    # After a user bind the connection binds as the service account again.
    # If that fails, the connection is still bound as the user: it must be
    # closed, not handed to the next request, which would then search with
    # the rights of that user.
    body = f"require valid_user;\nconnections 1;{TIMEOUTS}"
    http = ldap_server("rotating", body, bind_dn=ROTATING_DN, bind_secret=ROTATING_SECRET)
    server = nginx.start(http=http, server=protected_location("rotating"))
    wait_until_ready(server)

    with rotating_service_password("changed-" + "secret"):
        # Search and user bind succeed; the rebind afterwards fails.
        assert status(server, "bob") == 200
        assert "binddn bind failed (49: Invalid credentials)" in server.log()
        # The reconnect cannot bind as the service account either.
        assert status(server, "carol") == 503

    wait_until_ready(server)


def test_rebind_that_cannot_be_sent_keeps_the_answer_of_the_user_bind(nginx, proxy):
    # The connection stops taking data between the answer to the user bind
    # and the rebind as binddn: the send of the rebind fails. That used to
    # replace the answer of the user bind by "unavailable": 503 for the
    # right password (nal-k8u). The worker's sending side is shut down from
    # here, through a copy of its socket, while the proxy holds the answer
    # to the user bind; nginx learns of it only when it sends the rebind.
    proxy.half_close = True
    server = start(nginx, proxy)
    (worker,) = server.worker_pids()
    assert proxy.connections == 1

    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold_at(0x61)
        future = pool.submit(status, server, "bob")
        end = time.monotonic() + 2
        while not proxy.is_holding and time.monotonic() < end:
            time.sleep(0.01)
        assert proxy.is_holding, "the user bind never reached the server"
        (ldap,) = ldap_sockets(worker, proxy.port)
        ldap.shutdown(socket.SHUT_WR)
        ldap.close()
        proxy.release()
        result = future.result()

    assert "ldap_sasl_bind() failed (-1: Can't contact LDAP server)" in server.log()
    assert result == 200
    # The connection, still bound as bob, is closed: the next request does
    # not find it in the pool, where its send would fail as well.
    wait_until_ready(server)
    assert proxy.connections == 2
    assert "sending it again" not in server.log()


@pytest.mark.parametrize(
    ("auth", "expected"),
    [
        pytest.param(creds("bob"), 200, id="right-password"),
        pytest.param(("bob", "not-the-password"), 401, id="wrong-password"),
    ],
)
def test_rebind_that_is_never_answered_keeps_the_answer_of_the_user_bind(nginx, proxy, auth, expected):
    # The server answers the user bind, then hangs. The request_timeout used
    # to replace the answer of the user bind by "unavailable": 503.
    server = start(nginx, proxy)
    proxy.hold_at(0x61, skip=1)

    assert server.get(auth=auth, timeout=5).status_code == expected
    assert proxy.is_holding, "the rebind never reached the server"
    assert "Authentication timed out" in server.log()

    # The connection may still be bound as bob: it is closed, not reused.
    proxy.release()
    wait_until_ready(server)
    assert proxy.connections == 2


def start_with_user_bind(nginx, proxy: LdapProxy):
    """A server whose first operation for a request is the user bind."""
    body = f'require valid_user "uid=$remote_user,{PEOPLE_DN}";\nconnections 1;{TIMEOUTS}'
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)
    return server


def test_connection_is_not_reused_when_the_user_bind_timed_out(nginx, proxy):
    # The request times out while its user bind is in flight. The connection
    # may still become bound as that user, and the next request would send
    # its operation before the BindResponse arrives: close it instead.
    server = start_with_user_bind(nginx, proxy)
    assert proxy.connections == 1

    with proxy.holding():
        assert status(server, "alice") == 503

    wait_until_ready(server)
    assert proxy.connections == 2


def test_dead_connection_is_not_handed_out_after_a_timeout(nginx, proxy):
    # The server stops answering for good. The connection of the request
    # that timed out must not be given to the next request: a new one is
    # opened instead.
    server = start_with_user_bind(nginx, proxy)

    with proxy.holding():
        assert status(server, "alice") == 503
        assert status(server, "bob") == 503
        assert proxy.connections >= 2

    wait_until_ready(server)


def test_connection_lost_under_the_user_bind_fails_over_at_once(nginx, proxy):
    # The connection dies while the user bind is in flight: the server said
    # nothing about the password, so the next server decides. The request
    # used to go on to the rebind as binddn with no connection left and
    # wait in the queue for the reconnect (30 s here), until its
    # request_timeout gave up on the server.
    body = (
        f'require valid_user "uid=$remote_user,{PEOPLE_DN}";\nconnections 1;\n'
        "reconnect_timeout 30s;\nrequest_timeout 1s;"
    )
    http = ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port)) + ldap_server("direct")
    server = nginx.start(http=http, server=protected_location("proxied direct"))
    wait_until_ready(server)
    since = server.log_size()

    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold()
        future = pool.submit(status, server)
        time.sleep(0.3)
        started = time.monotonic()
        proxy.drop()
        proxy.release()
        result = future.result()
        elapsed = time.monotonic() - started

    assert result == 200
    assert elapsed < 0.5, f"the request waited {elapsed:.1f} s before trying the next server"
    assert "Authentication timed out" not in server.log(since)


def test_request_freed_while_it_waits_is_forgotten(nginx, proxy):
    # A reload makes the old worker shut down; worker_shutdown_timeout then
    # closes every connection in one pass: the client connections, which
    # terminates the requests still in the access phase without going
    # through the module, and the LDAP connections. A in flight on the only
    # connection and B in the waiting queue must not be left behind,
    # whichever of the connections is closed first: closing A's LDAP
    # connection must not wake a freed request, and the worker must exit
    # without a socket left open.
    body = f"require valid_user;\nconnections 1;{TIMEOUTS}"
    http = ldap_server("proxied", body, url=url_for("127.0.0.1", proxy.port))
    server = nginx.start(
        http=http, server=protected_location("proxied"), main="worker_shutdown_timeout 300ms;"
    )
    wait_until_ready(server)
    (old_worker,) = server.worker_pids()

    with ThreadPoolExecutor(max_workers=2) as pool, proxy.holding():
        pending = [pool.submit(status, server, uid) for uid in ["alice", "bob"]]
        time.sleep(0.3)
        server.reload()
        results = [p.result() for p in pending]
        end = time.monotonic() + 3
        while old_worker in server.worker_pids() and time.monotonic() < end:
            time.sleep(0.05)

    assert old_worker not in server.worker_pids(), "the old worker did not exit"
    # The request in flight (either one: they race for the connection) may
    # get the 503 of its closed LDAP connection before its client
    # connection is closed; the queued one is terminated without an answer.
    assert set(results) <= {None, 503}
    assert results.count(503) <= 1
    assert "open socket" not in server.log()
    wait_until_ready(server)


def start_with_reruns(nginx, proxy: LdapProxy):
    """A server whose requests run their phases again every 10 ms.

    test_rerun_phases (tests/modules/rerun_phases) stands in for events that
    run the phase engine while an LDAP operation is in flight, as an HTTP/3
    MAX_STREAM_DATA frame or another module may do.
    """
    body = f"require valid_user;\nconnections 1;{TIMEOUTS}"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(
        http=ldap_server("proxied", body, url=url),
        server="test_rerun_phases 10ms;\n" + protected_location("proxied"),
    )
    wait_until_ready(server)
    return server


@pytest.mark.parametrize(
    ("auth", "skip", "expected"),
    [
        pytest.param(("alice", "not-the-password"), 0, 401, id="user-bind"),
        pytest.param(creds("alice"), 1, 200, id="rebind"),
    ],
)
def test_bind_is_not_judged_before_its_answer_arrives(nginx, proxy, auth, skip, expected):
    # The search answer leaves ctx->replied set and ctx->error_code at
    # LDAP_SUCCESS. A run of the phases while the user bind is in flight
    # took that for a successful bind and allowed a wrong password; while
    # the rebind was in flight it returned the connection to the pool.
    server = start_with_reruns(nginx, proxy)

    with ThreadPoolExecutor(max_workers=1) as pool:
        proxy.hold_at(0x61, skip=skip)
        future = pool.submit(lambda: server.get(auth=auth, timeout=5).status_code)
        end = time.monotonic() + 2
        while not proxy.is_holding and time.monotonic() < end:
            time.sleep(0.01)
        assert proxy.is_holding, "the bind never reached the server"
        time.sleep(0.2)
        answered_early = future.done()
        proxy.release()
        result = future.result()

    assert not answered_early, f"answered {result} before the BindResponse arrived"
    assert result == expected
    assert "running the phases again" in server.log()


def session_status(session: requests.Session, url: str) -> int | None:
    """The status code, or None when no answer came within 5 s."""
    try:
        return session.get(url, auth=creds("bob"), timeout=5).status_code
    except (requests.ConnectionError, requests.Timeout):
        return None


def keepalive_requests_while_the_connection_is_reset(
    server, proxy: LdapProxy, count: int
) -> list[int | None]:
    """Send requests on kept-alive client connections and reset the LDAP
    connection, all while the worker is stopped: the worker then sees the
    requests before it reads the reset, and sends the first operation on a
    connection the kernel has already reset."""
    sessions = [requests.Session() for _ in range(count)]
    for session in sessions:
        assert session.get(server.url(), auth=creds("alice"), timeout=5).status_code == 200
    (worker,) = server.worker_pids()

    with ThreadPoolExecutor(max_workers=count) as pool:
        os.kill(worker, signal.SIGSTOP)
        try:
            futures = [pool.submit(session_status, session, server.url()) for session in sessions]
            time.sleep(0.3)
            proxy.reset()
            time.sleep(0.3)
        finally:
            os.kill(worker, signal.SIGCONT)
        return [future.result() for future in futures]


@pytest.mark.parametrize("starter", [start, start_with_user_bind], ids=["search", "user-bind"])
def test_operation_sent_on_a_reset_connection_is_sent_again(nginx, proxy, starter):
    # The failed send made OpenLDAP close its sockbuf inside
    # ldap_search_ext(); shutdown() of the reset socket failed, and the
    # sockbuf close called close_connection(), which unbound the same LDAP
    # handle again from inside the library: the worker hung for good
    # (PR #250 a02deb2, PR #251 3bdf4bc). Then the failed call was taken
    # for an answer about the credentials (401), and the dead connection
    # went back to the pool. The server never got the operation, and a
    # reset of an idle connection says nothing about the server: the
    # operation is sent again, once, on a new connection.
    server = starter(nginx, proxy)

    (result,) = keepalive_requests_while_the_connection_is_reset(server, proxy, 1)

    assert result is not None, "the request was never answered"
    assert result == 200
    log = server.log()
    assert "failed (-1: Can't contact LDAP server)" in log
    assert "sending it again" in log
    wait_until_ready(server)


@pytest.mark.parametrize("starter", [start, start_with_user_bind], ids=["search", "user-bind"])
def test_operation_sent_on_a_reset_connection_of_a_server_that_is_down_is_503(nginx, proxy, starter):
    # The new connection is refused too: the request does not wait for
    # its request_timeout once the one retry failed.
    server = starter(nginx, proxy)
    proxy.refuse()

    started = time.monotonic()
    (result,) = keepalive_requests_while_the_connection_is_reset(server, proxy, 1)
    elapsed = time.monotonic() - started

    assert result == 503
    assert elapsed < 1.5, f"answered after {elapsed:.1f} s"
    assert "Authentication timed out" not in server.log()


def test_operation_is_sent_again_only_once(nginx, proxy):
    # Both connections of the pool were reset: the operation fails on the
    # first, is sent again on the second, fails there too, and the request
    # answers 503 instead of trying on.
    server = start(nginx, proxy, connections=2)

    (result,) = keepalive_requests_while_the_connection_is_reset(server, proxy, 1)

    assert result == 503
    log = server.log()
    assert log.count("failed (-1: Can't contact LDAP server)") == 2
    assert log.count("sending it again") == 1
    wait_until_ready(server)


def test_connection_reset_under_a_send_is_not_handed_to_the_next_request(nginx, proxy):
    # The connection whose send failed has lost its socket inside OpenLDAP.
    # Given back to the pool, it went to the next request, which failed on
    # it too instead of waiting for the reconnect: one failed send only.
    server = start(nginx, proxy)

    results = keepalive_requests_while_the_connection_is_reset(server, proxy, 2)

    assert results == [200, 200]
    assert server.log().count("failed (-1: Can't contact LDAP server)") == 1


def test_connection_closed_after_a_request_timeout_is_reconnected_at_once(nginx, proxy):
    # The request that timed out took its connection down with it; nothing
    # says the server is down. With a long reconnect_timeout the next
    # requests waited for it and timed out too (audit V-04, PR #251 90708be).
    body = "require valid_user;\nconnections 1;\nreconnect_timeout 30s;\nrequest_timeout 1s;"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)

    with proxy.holding():
        assert status(server, "alice") == 503

    assert status(server, "bob") == 200
    assert proxy.connections == 2


@pytest.mark.parametrize("cut", ["drop", "reset"])
def test_idle_connection_closed_by_the_server_is_replaced_at_once(nginx, proxy, cut):
    # Servers and firewalls close idle connections (Active Directory after
    # 15 minutes by default). That is not an outage: the connection is
    # opened again at once and quietly, without waiting for
    # reconnect_timeout, during which every request failed with 503 and
    # each drop was logged as an error (kvspb#136 #222 #51).
    body = "require valid_user;\nconnections 1;\nreconnect_timeout 30s;\nrequest_timeout 2s;"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)
    since = server.log_size()

    getattr(proxy, cut)()
    time.sleep(0.3)

    assert status(server, "bob") == 200
    assert proxy.connections == 2
    log = server.log(since)
    assert "[error]" not in log, log
    assert "closed the idle connection" in log


class StopsReadingAfterTheBind(FakeLdapServer):
    """Answers the service bind, then reads nothing for a while: a large
    request fills the socket buffers and nginx gets EAGAIN under its send."""

    def __init__(self, pause: float) -> None:
        super().__init__()
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.pause = pause
        self.bound = threading.Event()

    def close_after(self, op: int) -> bool:
        if op == BIND_REQUEST and not self.bound.is_set():
            self.bound.set()
            time.sleep(self.pause)
        return False


@pytest.mark.parametrize("events", ["epoll", "poll"])
def test_operation_that_fills_the_send_buffer_is_sent_in_full(nginx, events):
    # libldap leaves an operation whose send got EAGAIN in the "writing"
    # state and sends the rest only from ldap_result() once the socket is
    # writable. The write handler of the connection did nothing, so the
    # search waited for the request_timeout although the server read again.
    fake = StopsReadingAfterTheBind(pause=1)
    try:
        body = "require valid_user;\nconnections 1;\nrequest_timeout 5s;"
        nginx.start(
            http=ldap_server("slow", body, url=fake.url()),
            server="large_client_header_buffers 2 8m;\n" + protected_location("slow"),
            events=f"use {events};",
        )
        assert fake.bound.wait(5), "the service bind never arrived"
        # Larger than the socket buffers of both ends together.
        login = "x" * (5 * 1024 * 1024)
        started = time.monotonic()
        response = requests.get(nginx.url(), auth=(login, "secret"), timeout=10)
        elapsed = time.monotonic() - started

        assert response.status_code == 401, nginx.log()
        assert elapsed < 4, f"the search was sent in full only after {elapsed:.1f} s"
        assert "Authentication timed out" not in nginx.log()
    finally:
        fake.close()


class DropsAfterTheBind(FakeLdapServer):
    """Accepts the service bind, then closes the connection at once."""

    def close_after(self, op: int) -> bool:
        return op == BIND_REQUEST


def test_server_that_drops_every_connection_is_not_reconnected_in_a_loop(nginx):
    fake = DropsAfterTheBind()
    try:
        body = "require valid_user;\nconnections 1;\nreconnect_timeout 1s;"
        nginx.start(http=ldap_server("dropping", body, url=fake.url()), server=protected_location("dropping"))
        time.sleep(1.5)

        # The first connect, one immediate reconnect after the first drop,
        # then one per reconnect_timeout.
        assert 2 <= fake.connections <= 4, fake.connections
    finally:
        fake.close()


def open_sockets(pid: int) -> int:
    return sum(1 for fd in Path(f"/proc/{pid}/fd").iterdir() if fd.resolve().name.startswith("socket:"))


def test_connections_do_not_pile_up_under_load_with_drops(nginx, proxy):
    # kvspb#186: with max_down_retries the number of connections in the
    # "writing" state grew steadily under load while the server dropped
    # connections. Neither the LDAP connections nor the client connections
    # of the worker may outgrow the pool once the load is over.
    body = "require valid_user;\nconnections 3;\nmax_down_retries 5;\nreconnect_timeout 200ms;\nrequest_timeout 2s;"
    url = url_for("127.0.0.1", proxy.port)
    server = nginx.start(http=ldap_server("proxied", body, url=url), server=protected_location("proxied"))
    wait_until_ready(server)
    (worker,) = server.worker_pids()
    before = open_sockets(worker)

    with ThreadPoolExecutor(max_workers=16) as pool:
        pending = [pool.submit(status, server, uid, 10) for uid in ["alice", "bob", "carol", "dave"] * 50]
        for _ in range(5):
            time.sleep(0.2)
            proxy.drop()
        results = [p.result() for p in pending]

    assert set(results) <= {200, 503}
    wait_until_ready(server)
    time.sleep(0.5)
    assert open_sockets(worker) <= before
