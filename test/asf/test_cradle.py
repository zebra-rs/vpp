#!/usr/bin/env python3
"""cradle plugin test"""

import os
import stat
import subprocess
import unittest

from config import config
from asfframework import VppAsfTestCase, VppTestRunner


def find_client():
    # "make test" has the binaries in vpp/bin of the build directory, "ninja
    # test" in bin
    for d in ("vpp/bin", "bin"):
        path = f"{config.vpp_build_dir}/{d}/cradle_test_client"
        if os.path.exists(path):
            return path
    return None


CLIENT = find_client()


@unittest.skipIf("cradle" in config.excluded_plugins, "Exclude cradle plugin tests")
@unittest.skipUnless(CLIENT, "cradle plugin is not built, it needs grpc++")
class TestCradle(VppAsfTestCase):
    """cradle gRPC server"""

    extra_vpp_plugin_config = ["plugin cradle_plugin.so { enable }"]

    @classmethod
    def setUpClass(cls):
        super(TestCradle, cls).setUpClass()

    @classmethod
    def tearDownClass(cls):
        super(TestCradle, cls).tearDownClass()

    def setUp(self):
        super(TestCradle, self).setUp()
        # the server is started by its own thread once the main loop runs
        for _ in range(100):
            if "listening" in self.vapi.cli("show cradle"):
                return
            self.sleep(0.1)
        self.fail("the server did not start: " + self.vapi.cli("show cradle"))

    def socket(self):
        # the default: cradle.sock in the runtime directory of VPP
        return f"{self.tempdir}/cradle.sock"

    def client(self, *args, instance=None):
        # a client names itself with --instance, see "Clients" in cradle.rst
        name = ["--instance", str(instance)] if instance else []
        r = subprocess.run(
            [CLIENT, *name, self.socket(), *args],
            capture_output=True,
            text=True,
            timeout=120,
        )
        self.logger.info(f"cradle_test_client {args}: {r.returncode}\n{r.stdout}")
        if r.stderr:
            self.logger.info(r.stderr)
        return r

    def ok(self, *args, instance=None):
        r = self.client(*args, instance=instance)
        self.assertEqual(r.returncode, 0, f"{args}: {r.stderr}")
        return r.stdout

    def refused(self, status, *args):
        """the call fails with this gRPC status"""
        r = self.client(*args)
        self.assertEqual(r.returncode, 1, f"{args}: {r.stdout}")
        self.assertIn(f"status {status}:", r.stderr)
        return r.stderr

    def stats(self, instance=None):
        out = self.ok("stats", instance=instance)
        return {k: int(v) for k, v in (l.split() for l in out.splitlines())}

    def test_listening(self):
        """the server listens on a socket only the user and the group can use"""
        self.assertIn("listening", self.vapi.cli("show cradle"))
        mode = os.stat(self.socket()).st_mode
        self.assertTrue(stat.S_ISSOCK(mode))
        self.assertEqual(stat.S_IMODE(mode), 0o660)

        # the directory which the socket was created in is gone
        left = [f for f in os.listdir(self.tempdir) if f.startswith(".cr")]
        self.assertEqual(left, [])

    def test_get_stats(self):
        """GetStats is executed by the main thread"""
        before = self.stats()
        after = self.stats()
        self.assertEqual(after["rpc_calls"], before["rpc_calls"] + 1)
        self.assertEqual(after["rpc_failed"], 0)

        # the same for as long as this VPP runs, a client tells a restart by it
        self.assertGreater(before["engine_start_time"], 0)
        self.assertEqual(after["engine_start_time"], before["engine_start_time"])

    def test_unimplemented(self):
        """an RPC which VPP does not have answers UNIMPLEMENTED"""
        r = self.client("unimplemented")
        self.assertEqual(r.returncode, 0)

    def test_load(self):
        """calls from several threads are all answered"""
        before = self.stats()
        r = self.client("bench", "5000", "8")
        self.assertEqual(r.returncode, 0)
        self.assertIn("calls 5000 ok, 0 failed", r.stdout)

        after = self.stats()
        self.assertEqual(after["rpc_calls"], before["rpc_calls"] + 5001)
        self.assertEqual(after["rpc_failed"], 0)

        # the main loop is alive and nothing is left over
        self.assertIn("0 now", self.vapi.cli("show cradle"))

    # The tests below share one VPP: each uses ids and prefixes of its own
    # and takes its routes away. An interface of the contract is one of
    # Linux, which the plugin finds through linux-cp; there is none here, so
    # the nexthops are gateways which VPP's FIB resolves itself. Ports and
    # interfaces are tested with zebra-rs, by its vpp_cradle features.

    def test_route(self):
        """a route is in the FIB under the source of the plugin"""
        self.ok("nexthop", "101", "via", "10.255.0.1")
        self.ok("route", "add", "10.101.0.0/24", "101")
        fib = self.vapi.cli("show ip fib 10.101.0.0/24")
        self.assertIn("cradle", fib)
        self.assertIn("via 10.255.0.1", fib)
        self.assertIn(
            "10.101.0.0/24 table 0 id 101 flags 0 via '10.255.0.1'",
            self.ok("dump", "ipv4", "resolve"),
        )

        # set again, it is the same route
        before = self.stats()["routes4"]
        self.ok("route", "add", "10.101.0.0/24", "101")
        self.assertEqual(self.stats()["routes4"], before)

        self.ok("route", "del", "10.101.0.0/24")
        self.assertNotIn("cradle", self.vapi.cli("show ip fib 10.101.0.0/24"))
        self.assertEqual(self.stats()["routes4"], before - 1)

        # a route which is not there is deleted all the same
        self.ok("route", "del", "10.101.0.0/24")

    def test_route6(self):
        """the same for IPv6"""
        self.ok("nexthop", "102", "via", "2001:db8:255::1")
        self.ok("route", "add", "2001:db8:102::/64", "102")
        fib = self.vapi.cli("show ip6 fib 2001:db8:102::/64")
        self.assertIn("cradle", fib)
        self.assertIn("via 2001:db8:255::1", fib)
        self.assertIn("2001:db8:102::/64 table 0 id 102", self.ok("dump", "ipv6"))

        self.ok("route", "del", "2001:db8:102::/64")
        self.assertNotIn("cradle", self.vapi.cli("show ip6 fib 2001:db8:102::/64"))

    def test_group(self):
        """the nexthops of a group are the paths of a route"""
        self.ok("nexthop", "111", "via", "10.255.0.11")
        self.ok("nexthop", "112", "via", "10.255.0.12")
        self.ok("group", "110", "111", "112")
        self.ok("route", "add", "10.110.0.0/24", "110", "group")
        fib = self.vapi.cli("show ip fib 10.110.0.0/24")
        self.assertIn("via 10.255.0.11", fib)
        self.assertIn("via 10.255.0.12", fib)
        self.assertIn("group 110 members 111 112", self.ok("dump", "nexthop"))

        # the route goes from the group to one nexthop, in place
        self.ok("route", "add", "10.110.0.0/24", "111")
        fib = self.vapi.cli("show ip fib 10.110.0.0/24")
        self.assertIn("via 10.255.0.11", fib)
        self.assertNotIn("via 10.255.0.12", fib)

        self.ok("route", "del", "10.110.0.0/24")

    def test_table(self):
        """a route names its table, which is made when it is first named"""
        self.ok("nexthop", "121", "via", "10.255.0.21")
        self.ok("route", "add", "10.120.0.0/24", "121", "table", "1200")
        self.assertIn("cradle", self.vapi.cli("show ip fib table 1200 10.120.0.0/24"))
        self.assertNotIn("cradle", self.vapi.cli("show ip fib table 0 10.120.0.0/24"))
        self.assertIn(
            "10.120.0.0/24 table 1200 id 121",
            self.ok("dump", "ipv4", "table", "1200"),
        )
        self.ok("route", "del", "10.120.0.0/24", "table", "1200")

    def test_refused(self):
        """what cannot be programmed is refused, with the reason"""
        failed = self.stats()["rpc_failed"]

        # NOT_FOUND: the nexthop or the group was never set
        self.assertIn(
            "nexthop 999", self.refused(5, "route", "add", "10.130.0.0/24", "999")
        )
        self.refused(5, "route", "add", "10.130.0.0/24", "998", "group")

        # FAILED_PRECONDITION: the interface is not one linux-cp has a pair for
        self.ok("nexthop", "131", "via", "10.255.0.31", "ifindex", "4242")
        self.refused(9, "route", "add", "10.130.0.0/24", "131")

        # UNIMPLEMENTED: a nexthop with labels is kept, a route cannot use it
        self.ok("nexthop", "132", "via", "10.255.0.32", "label", "100")
        self.refused(12, "route", "add", "10.130.0.0/24", "132")

        # INVALID_ARGUMENT is answered before the main thread sees the call
        self.refused(3, "route", "add", "10.130.0.0/33", "131")

        self.assertEqual(self.stats()["rpc_failed"], failed + 4)
        self.assertNotIn("cradle", self.vapi.cli("show ip fib 10.130.0.0/24"))

    def test_capabilities(self):
        """the plugin says what it is and what it can do"""
        caps = self.ok("capabilities").splitlines()
        self.assertIn("engine vpp", caps)
        self.assertIn("feature resync", caps)
        # the instance is the one a probe reads, and stays
        instance = [l for l in caps if l.startswith("instance ")]
        self.assertEqual(instance, [f"instance {self.stats()['engine_start_time']}"])
        self.assertEqual(self.ok("capabilities").splitlines(), caps)

    def test_y_resync(self):
        """a client keeps what the last one left, and ends with what it sent"""
        # Named so that it runs after the tests without a name, and before
        # the one which removes everything.
        self.ok("nexthop", "151", "via", "10.255.0.51", instance=5151)
        self.ok("nexthop", "152", "via", "10.255.0.52", instance=5151)
        self.ok("route", "add", "10.151.0.0/24", "151", instance=5151)
        self.ok("route", "add", "10.152.0.0/24", "152", instance=5151)
        self.ok("route", "add", "2001:db8:151::/64", "152", instance=5151)
        self.ok("route", "add", "10.153.0.0/24", "151", "table", "1510", instance=5151)
        before = self.stats()

        # another client reads: that decides nothing
        self.assertEqual(self.stats(instance=5152)["routes4"], before["routes4"])
        self.assertEqual(self.stats()["client_sessions"], before["client_sessions"])

        # it begins a resync: it is the client now, and everything stays
        self.ok("resync", "begin", instance=5152)
        open_ = self.stats()
        self.assertEqual(open_["client_sessions"], before["client_sessions"] + 1)
        self.assertEqual(open_["flushes"], before["flushes"])
        self.assertEqual(open_["routes4"], before["routes4"])
        self.assertEqual(open_["resync_open"], 1)
        self.assertIn("via 10.255.0.52", self.vapi.cli("show ip fib 10.152.0.0/24"))

        # it sends one of the routes again, by another nexthop id
        self.ok("nexthop", "161", "via", "10.255.0.51", instance=5152)
        self.ok("route", "add", "10.151.0.0/24", "161", instance=5152)

        # the end: what it did not send goes, with the table nothing is in
        out = self.ok("resync", "end", instance=5152)
        self.assertIn("removed 3 routes, 2 nexthops, 0 ports", out)
        after = self.stats()
        self.assertEqual(after["routes4"], before["routes4"] - 2)
        self.assertEqual(after["routes6"], before["routes6"] - 1)
        self.assertEqual(after["tables"], before["tables"] - 1)
        self.assertEqual(after["resync_open"], 0)
        self.assertEqual(after["swept_routes"], before["swept_routes"] + 3)
        self.assertIn("cradle", self.vapi.cli("show ip fib 10.151.0.0/24"))
        self.assertNotIn("cradle", self.vapi.cli("show ip fib 10.152.0.0/24"))
        self.assertNotIn("cradle", self.vapi.cli("show ip6 fib 2001:db8:151::/64"))
        self.assertIn(
            "10.151.0.0/24 table 0 id 161", self.ok("dump", "ipv4", instance=5152)
        )

        # an end which no begin came before removes nothing
        self.assertIn("removed 0 routes", self.ok("resync", "end", instance=5152))
        self.assertEqual(self.stats()["routes4"], after["routes4"])

        self.ok("route", "del", "10.151.0.0/24", instance=5152)

    def test_z_new_client(self):
        """a client which knows no resync takes over: what was there goes"""
        # Named so that it runs last: from here on the plugin has a client
        # with a name, which stays.
        self.ok("nexthop", "141", "via", "10.255.0.41")
        before = self.stats()
        out = self.ok("load", "20000", "141", "batch", "1000")
        self.assertIn("added 20000 routes, 0 calls failed", out)
        self.assertEqual(self.stats()["routes4"], before["routes4"] + 20000)
        self.assertIn("cradle", self.vapi.cli("show ip fib 1.0.0.0/24"))

        # a call which reads is not a client yet
        self.assertEqual(
            self.stats(instance=4242)["routes4"], before["routes4"] + 20000
        )

        # its first change: everything goes before that is executed
        self.ok("nexthop", "142", "via", "10.255.0.42", instance=4242)
        after = self.stats(instance=4242)
        self.assertEqual(after["routes4"], 0)
        self.assertEqual(after["nexthops"], 1)
        self.assertEqual(after["flushes"], before["flushes"] + 1)
        self.assertEqual(
            after["flushed_routes"],
            before["flushed_routes"] + before["routes4"] + 20000,
        )
        self.assertEqual(after["client_sessions"], before["client_sessions"] + 1)
        self.assertNotIn("cradle", self.vapi.cli("show ip fib 1.0.0.0/24"))

        # the same name again, and a call without one: nothing is removed
        self.ok("route", "add", "10.140.0.0/24", "142", instance=4242)
        self.assertEqual(self.stats(instance=4242)["routes4"], 1)
        self.assertEqual(self.stats()["routes4"], 1)
        self.assertEqual(self.stats()["flushes"], after["flushes"])

        # another name: again
        self.ok("nexthop", "143", "via", "10.255.0.43", instance=4243)
        self.assertEqual(self.stats(instance=4243)["routes4"], 0)
        self.assertNotIn("cradle", self.vapi.cli("show ip fib 10.140.0.0/24"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
