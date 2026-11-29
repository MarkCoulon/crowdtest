"""Tests for the target safety checks."""

import socket
import unittest
import unittest.mock

from crowdtest import safety
from crowdtest.safety import SafetyRefusal, check_tls, check_url, hide_credentials, pin_connections


class SafetyTests(unittest.TestCase):
    """Only local and private hosts pass."""

    def test_local_and_private_accepted(self) -> None:
        """Loopback, localhost and private literals pass."""
        for url in ("http://127.0.0.1:8000", "http://localhost/", "https://172.20.1.3/x", "http://[::1]/"):
            check_url(url)

    def test_credentials_are_hidden_in_urls_and_refusals(self) -> None:
        """user:password@ is dropped from text, and a refusal for a bad URL never prints it."""
        self.assertEqual(hide_credentials("failed at http://bob:p@ss@host:8000/x?a=b@c"), "failed at http://host:8000/x?a=b@c")
        with self.assertRaises(SafetyRefusal) as caught:
            check_url("ftp://bob:secret@localhost/")
        self.assertNotIn("secret", str(caught.exception))

    def test_public_refused_unless_allowed(self) -> None:
        """A public literal needs allow:."""
        with self.assertRaises(SafetyRefusal) as caught:
            check_url("http://8.8.8.8/")
        self.assertIn("allow:", str(caught.exception))
        check_url("http://8.8.8.8/", allow=["8.8.8.8"])

    def test_link_local_never_allowed(self) -> None:
        """The metadata address is refused even when allowed."""
        with self.assertRaises(SafetyRefusal):
            check_url("http://169.254.169.254/latest", allow=["169.254.169.254"])
        with self.assertRaises(SafetyRefusal):
            check_url("http://[fe80::1]/")

    def test_parser_mismatch_is_refused(self) -> None:
        """A backslash makes urlparse and the HTTP client disagree on the host, so it is refused."""
        for url in ("http://evil.example\\@localhost/x", "http://127.0.0.1:80\\@evil.example/"):
            with self.assertRaisesRegex(SafetyRefusal, "ambiguous"):
                check_url(url)

    def test_malformed_url_is_a_refusal(self) -> None:
        """A URL urlparse cannot read is refused with a plain message, not a raw ValueError."""
        with self.assertRaisesRegex(SafetyRefusal, "not a valid URL"):
            check_url("http://[::1")

    def test_bad_scheme_and_unresolvable(self) -> None:
        """Non-http schemes and unresolvable names are refused."""
        with self.assertRaises(SafetyRefusal):
            check_url("ftp://127.0.0.1/")
        with self.assertRaises(SafetyRefusal):
            check_url("http://no-such-host.invalid/")

    def test_edge_cases(self) -> None:
        """Case-insensitive allow, bad port, bad host and IPv6 metadata are handled."""
        check_url("http://8.8.8.8/", allow=["8.8.8.8"])
        for url in ("http://localhost:abc/", "http://a..b/", "http://[fd00:ec2::254]/"):
            with self.assertRaises(SafetyRefusal, msg=url):
                check_url(url, allow=["fd00:ec2::254"])

    def test_allow_ignores_case(self) -> None:
        """An allow entry matches the host whatever its case."""
        with unittest.mock.patch("crowdtest.safety._addresses", return_value=["8.8.8.8"]):
            check_url("http://Example.COM/", allow=["example.com"])
            check_url("http://example.com/", allow=["EXAMPLE.com"])

    def test_check_tls(self) -> None:
        """verify_tls false needs a local or private target."""
        check_tls("http://127.0.0.1/", False)
        check_tls("http://8.8.8.8/", True)
        with self.assertRaises(SafetyRefusal) as caught:
            check_tls("http://8.8.8.8/", False)
        self.assertIn("verify_tls", str(caught.exception))

    def test_connection_is_pinned_to_the_validated_address(self) -> None:
        """If DNS later answers with a private-to-metadata address, the connection still goes to the first, validated one."""
        answers = [[(0, 0, 0, "", ("10.0.0.5", 0))], [(0, 0, 0, "", ("169.254.169.254", 0))]]
        with unittest.mock.patch.dict(safety._resolved, clear=True), \
                unittest.mock.patch.object(safety.socket, "getaddrinfo", side_effect=answers), \
                unittest.mock.patch.object(safety, "_real_create_connection") as real:
            check_url("http://rebind.test/", allow=["rebind.test"])
            pin_connections()
            safety.connection.create_connection(("rebind.test", 80), timeout=3)
            real.assert_called_once_with(("10.0.0.5", 80), timeout=3)
            with self.assertRaises(SafetyRefusal):  # a fresh run would resolve again and be refused
                safety._resolved.clear()
                check_url("http://rebind.test/")



class PinnedConnectionTests(unittest.TestCase):
    """The real urllib3 connect path uses the validated address and the cache expires."""

    def test_a_real_socket_connection_ignores_a_changed_dns_answer(self) -> None:
        """After check_url, DNS says 169.254.169.254, but the connection still reaches the validated loopback listener."""
        real, lookups = safety.socket.getaddrinfo, []

        def hostile_dns(host, *args, **kwargs):
            """First answer is loopback, every later answer for the name is cloud metadata; literal IPs resolve normally."""
            if host != "pin.test":
                return real(host, *args, **kwargs)
            lookups.append(host)
            return [(0, 0, 0, "", ("127.0.0.1" if len(lookups) == 1 else "169.254.169.254", 0))]

        with socket.socket() as listener, unittest.mock.patch.dict(safety._resolved, clear=True), \
                unittest.mock.patch.object(safety.socket, "getaddrinfo", hostile_dns):
            listener.bind(("127.0.0.1", 0))
            listener.listen()
            check_url("http://pin.test/")
            pin_connections()
            with safety.connection.create_connection(("pin.test", listener.getsockname()[1]), timeout=3) as client:
                self.assertEqual(client.getpeername()[0], "127.0.0.1")
            self.assertEqual(len(lookups), 1)

    def test_a_resolved_host_is_resolved_and_validated_again_after_the_ttl(self) -> None:
        """A compose service that moved to a new address is picked up after 60 s, not kept for the whole run."""
        answers = [[(0, 0, 0, "", ("10.0.0.5", 0))], [(0, 0, 0, "", ("10.0.0.6", 0))]]
        with unittest.mock.patch.dict(safety._resolved, clear=True), \
                unittest.mock.patch.object(safety.socket, "getaddrinfo", side_effect=answers), \
                unittest.mock.patch.object(safety.time, "monotonic", side_effect=[100, 130, 200, 200]):
            self.assertEqual(safety._addresses("moving.test"), ["10.0.0.5"])
            self.assertEqual(safety._addresses("moving.test"), ["10.0.0.5"])
            self.assertEqual(safety._addresses("moving.test"), ["10.0.0.6"])
