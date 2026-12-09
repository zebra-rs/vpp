#!/usr/bin/env python3
"""cradle plugin test"""

import os
import re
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

    def segments(self, show):
        """the lists of segments which a show command of VPP prints, each once"""
        # VPP prints a separator behind the last segment and takes it back
        out = self.vapi.cli(show).replace("\x08", "")
        return sorted(set(re.findall(r"Segments:< (.*?),\s+>", out)))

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
        self.assertEqual(after["rpc_failed"], before["rpc_failed"])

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
        self.assertEqual(after["rpc_failed"], before["rpc_failed"])

        # the main loop is alive and nothing is left over
        self.assertIn("0 now", self.vapi.cli("show cradle"))

    # The tests below share one VPP: each uses ids and prefixes of its own
    # and takes its routes away. A table stays once it was named, so a route
    # is looked for by the source of the plugin on it, "cradle refs". An
    # interface of the contract is one of Linux, which the plugin finds
    # through linux-cp; there is none here, so the nexthops are gateways
    # which VPP's FIB resolves itself, and no packet is forwarded. Ports,
    # interfaces and forwarding are tested with zebra-rs, by its vpp_cradle
    # features.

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
        self.assertNotIn("cradle refs", self.vapi.cli("show ip fib 10.101.0.0/24"))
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
        self.assertNotIn("cradle refs", self.vapi.cli("show ip6 fib 2001:db8:102::/64"))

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
        self.assertNotIn(
            "cradle refs", self.vapi.cli("show ip fib table 0 10.120.0.0/24")
        )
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

        # UNIMPLEMENTED: a nexthop into a tunnel is kept, a route cannot use it
        self.ok("nexthop", "132", "via", "10.255.0.32", "gtp", "10.255.0.99")
        self.refused(12, "route", "add", "10.130.0.0/24", "132")

        # INVALID_ARGUMENT is answered before the main thread sees the call
        self.refused(3, "route", "add", "10.130.0.0/33", "131")

        self.assertEqual(self.stats()["rpc_failed"], failed + 4)
        self.assertNotIn("cradle refs", self.vapi.cli("show ip fib 10.130.0.0/24"))

    def test_labels(self):
        """a nexthop puts its labels on the packets of a route"""
        self.ok(
            "nexthop", "171", "via", "10.255.0.71", "label", "1710", "label", "1711"
        )
        self.ok("route", "add", "10.171.0.0/24", "171")
        fib = self.vapi.cli("show ip fib 10.171.0.0/24")
        # the TTL of the labels is that of the packet unless pipe is said
        self.assertIn(
            "labels:[[1710 uniform ttl:0 exp:0][1711 uniform ttl:0 exp:0]]", fib
        )
        self.assertIn(
            "10.171.0.0/24 table 0 id 171 flags 0 via '10.255.0.71' ifindex 0 "
            "nh-flags 4 labels 1710 1711",
            self.ok("dump", "ipv4", "resolve"),
        )

        # set again without them, and the route again: they are gone
        self.ok("nexthop", "171", "via", "10.255.0.71")
        self.ok("route", "add", "10.171.0.0/24", "171")
        self.assertNotIn("labels:", self.vapi.cli("show ip fib 10.171.0.0/24"))

        self.ok(
            "nexthop", "172", "via", "2001:db8:172::1", "label", "1720", "ttl", "pipe"
        )
        self.ok("route", "add", "2001:db8:1720::/64", "172")
        fib = self.vapi.cli("show ip6 fib 2001:db8:1720::/64")
        self.assertIn("labels:[[1720 pipe ttl:255 exp:0]]", fib)

        # INVALID_ARGUMENT: more labels than a nexthop has, a label of 21 bits
        self.refused(3, "nexthop", "173", "via", "10.255.0.73", *["label", "100"] * 13)
        self.refused(3, "nexthop", "173", "via", "10.255.0.73", "label", "1048576")

        self.ok("route", "del", "10.171.0.0/24")
        self.ok("route", "del", "2001:db8:1720::/64")

    def test_ilm(self):
        """an incoming label is swapped, popped, or popped into a table"""
        before = self.stats()
        self.ok("nexthop", "181", "via", "10.255.0.81", "label", "1810")
        self.ok("nexthop", "182", "via", "2001:db8:182::1")
        self.ok("nexthop", "183")

        # the nexthop has labels: a swap, whether the label is the last or not
        self.ok("ilm", "add", "18001", "181", "swap")
        fib = self.vapi.cli("show mpls fib 18001")
        self.assertIn("18001:neos/21", fib)
        self.assertIn("18001:eos/21", fib)
        self.assertEqual(fib.count("labels:[[1810 uniform ttl:0 exp:0]]"), 2)

        # it has none: the label is popped and the packet goes to the gateway
        self.ok("ilm", "add", "18002", "182", "swap")
        fib = self.vapi.cli("show mpls fib 18002")
        self.assertEqual(fib.count("labels:[[pop pipe"), 2)
        self.assertEqual(fib.count("via 2001:db8:182::1"), 2)

        # it has nothing: the label is the router's own, what is under it is
        # looked up, a label in the MPLS table and a packet in the default one
        self.ok("ilm", "add", "18003", "183", "swap")
        fib = self.vapi.cli("show mpls fib 18003")
        self.assertIn("unicast lookup in MPLS-VRF:0", fib)
        self.assertIn("cradle-mpls-pop-ip: ip4 table 0, ip6 table 0, pipe", fib)

        # the label of a VRF: the last one only, a packet of either family
        self.ok("ilm", "add", "18004", "183", "pop-l3", "table", "1800", "uniform")
        fib = self.vapi.cli("show mpls fib 18004")
        self.assertNotIn("18004:neos/21", fib)
        self.assertIn(
            "cradle-mpls-pop-ip: ip4 table 1800, ip6 table 1800, uniform", fib
        )
        self.assertIn("ip4, uniform", fib)
        self.assertIn("unicast lookup in ipv6-VRF:1800", fib)

        dump = self.ok("dump", "mpls", "resolve")
        self.assertIn(
            "label 18001 swap id 181 table 0 via '10.255.0.81' ifindex 0 "
            "nh-flags 4 labels 1810",
            dump,
        )
        self.assertIn("label 18004 pop_l3 id 183 table 1800 via ''", dump)
        self.assertIn("label 18004 pop_l3 id 183 table 1800\n", self.ok("dump", "mpls"))
        self.assertEqual(self.stats()["labels"], before["labels"] + 4)

        # set again as something else, each is changed where it is
        self.ok("ilm", "add", "18004", "181", "swap")
        self.assertIn("18004:neos/21", self.vapi.cli("show mpls fib 18004"))
        self.ok("ilm", "add", "18001", "183", "pop-l3", "table", "1800")
        fib = self.vapi.cli("show mpls fib 18001")
        self.assertNotIn("18001:neos/21", fib)
        self.assertIn("ip4 table 1800, ip6 table 1800, pipe", fib)
        self.ok("ilm", "add", "18002", "181", "swap")
        self.assertNotIn("labels:[[pop", self.vapi.cli("show mpls fib 18002"))
        self.assertEqual(self.stats()["labels"], before["labels"] + 4)

        # UNIMPLEMENTED into a bridge domain, INVALID_ARGUMENT a reserved
        # label, NOT_FOUND a nexthop which was never set
        self.refused(12, "ilm", "add", "18005", "183", "pop-l2")
        self.refused(3, "ilm", "add", "15", "183", "swap")
        self.refused(5, "ilm", "add", "18005", "9999", "swap")
        self.assertNotIn("18005:", self.vapi.cli("show mpls fib 18005"))

        # a label which is not there is deleted without an error
        for label in ("18001", "18002", "18003", "18004", "18009"):
            self.ok("ilm", "del", label)
            self.assertNotIn(f"{label}:", self.vapi.cli(f"show mpls fib {label}"))
        after = self.stats()
        self.assertEqual(after["labels"], before["labels"])
        self.assertEqual(after["label_dels_absent"], before["label_dels_absent"] + 1)
        self.assertEqual(after["label_errors"], before["label_errors"] + 3)

    def test_sid(self):
        """a local SID is one of VPP, with the behaviour which does the same"""
        before = self.stats()

        # the micro-SID of the node: 16 bits behind a block of 32
        self.ok("sid", "add", "fcbb:bb01:1::/48", "uN", "block", "32")
        self.ok("sid", "add", "fcbb:bb01:1:40::", "End.DT46", "table", "1910")
        self.ok("sid", "add", "fcbb:bb01:1:41::", "End.DT4", "table", "1910")
        self.ok("sid", "add", "fcbb:bb01:1:42::", "End.DT6", "table", "1910")
        self.ok("sid", "add", "fcbb:bb01:1:43::", "End")
        self.ok("sid", "add", "fcbb:bb01:1:44::", "End.T", "table", "1910", "psp")

        self.assertIn(
            "SR: localsid_index:", self.vapi.cli("show ip6 fib fcbb:bb01:1::/48")
        )
        # the one behaviour which is the plugin's: either family into the table
        self.assertIn(
            "cradle-srv6-end-dt46: table 1910",
            self.vapi.cli("show ip6 fib fcbb:bb01:1:40::/128"),
        )
        sids = self.vapi.cli("show sr localsids")
        for behavior in ("uN (flex)", "cradle.dt46", "DT4", "DT6", "End", "T"):
            self.assertRegex(sids, rf"Behavior:\s+{re.escape(behavior)}")
        self.assertRegex(sids, r"PSP:\s+True")
        self.assertIn("ipv4-VRF:1910", self.vapi.cli("show ip fib table 1910"))

        shown = self.vapi.cli("show cradle sids")
        self.assertIn("SID fcbb:bb01:1::/48 uN block 32", shown)
        self.assertIn("SID fcbb:bb01:1:44::/128 End.T table 1910 psp", shown)
        dump = self.ok("dump", "srv6")
        self.assertIn("sid fcbb:bb01:1::/48 uN flavors 0 table 0 id 0", dump)
        self.assertIn("sid fcbb:bb01:1:40::/128 End.DT46 flavors 0 table 1910", dump)
        self.assertIn("sid fcbb:bb01:1:44::/128 End.T flavors 1 table 1910", dump)
        mid = self.stats()
        self.assertEqual(mid["sids"], before["sids"] + 6)
        self.assertEqual(mid["tables"], before["tables"] + 1)

        # set again as it is, it stays; as something else, it is made anew
        self.ok("sid", "add", "fcbb:bb01:1:40::", "End.DT46", "table", "1910")
        self.assertEqual(self.vapi.cli("show sr localsids"), sids)
        self.ok("sid", "add", "fcbb:bb01:1:41::", "End.DT6", "table", "1910")
        self.assertIn("sid fcbb:bb01:1:41::/128 End.DT6", self.ok("dump", "srv6"))
        self.assertNotRegex(self.vapi.cli("show sr localsids"), r"Behavior:\s+DT4")
        self.assertEqual(self.stats()["sids"], mid["sids"])

        # UNIMPLEMENTED: a behaviour VPP does not have, a micro-SID with a
        # table, a number which is no behaviour, a flavor VPP does not do
        self.refused(12, "sid", "add", "fcbb:bb01:1:50::", "End.DT2U")
        self.refused(12, "sid", "add", "fcbb:bb01:1:53::", "End", "psp", "usd")
        self.refused(
            12, "sid", "add", "fcbb:bb01:2::/48", "uN", "block", "32", "table", "1910"
        )
        self.refused(12, "sid", "add", "fcbb:bb01:1:51::", "99")
        # INVALID_ARGUMENT: a micro-SID which says no block, a SID to a
        # neighbour which names none; NOT_FOUND: a nexthop which was never set
        self.refused(3, "sid", "add", "fcbb:bb01:2::/48", "uN")
        self.refused(3, "sid", "add", "fcbb:bb01:1:52::", "End.X")
        self.refused(5, "sid", "add", "fcbb:bb01:1:52::", "End.X", "nexthop", "9999")
        # FAILED_PRECONDITION: the prefix is a route already
        self.ok("nexthop", "191", "via", "2001:db8:191::1")
        self.ok("route", "add", "fcbb:bb01:3::/48", "191")
        self.assertIn(
            "VPP has a route",
            self.refused(9, "sid", "add", "fcbb:bb01:3::/48", "uN", "block", "32"),
        )
        self.ok("route", "del", "fcbb:bb01:3::/48")
        self.assertNotIn("fcbb:bb01:3::", self.vapi.cli("show sr localsids"))

        # a SID which is not there is deleted without an error
        for sid in ("1::/48", "1:40::", "1:41::", "1:42::", "1:43::", "1:44::", "9::"):
            self.ok("sid", "del", f"fcbb:bb01:{sid}")
        self.assertNotIn("fcbb:bb01:", self.vapi.cli("show sr localsids"))
        self.assertNotIn(
            "end-dt46", self.vapi.cli("show ip6 fib fcbb:bb01:1:40::/128")
        )
        after = self.stats()
        self.assertEqual(after["sids"], before["sids"])
        self.assertEqual(after["sid_dels"], before["sid_dels"] + 6)
        self.assertEqual(after["sid_dels_absent"], before["sid_dels_absent"] + 1)
        self.assertEqual(after["sid_errors"], before["sid_errors"] + 8)

    def test_segments(self):
        """a nexthop puts its segments on the packets of a route"""
        before = self.stats()
        self.ok("source", "fcbb:bb02:1::")
        self.ok("nexthop", "201", "via", "fe80::1", "seg", "fcbb:bb02:3:40::")
        self.ok("route", "add", "10.201.0.0/24", "201", "table", "2010")
        self.ok("route", "add", "2001:db8:201::/64", "201", "table", "2010")

        # the nexthop is a policy of VPP, by an address made of its id, and
        # the routes of both families go through that
        policies = self.vapi.cli("show sr policies")
        self.assertIn("BSID: fd63:7261:646c:6500::c9", policies)
        self.assertIn("EncapSrcIP: fcbb:bb02:1::", policies)
        for show in (
            "show ip fib table 2010 10.201.0.0/24",
            "show ip6 fib table 2010 2001:db8:201::/64",
        ):
            fib = self.vapi.cli(show)
            # exempt from the check of the source of a packet to VPP itself,
            # which a route through no interface would fail
            self.assertIn("cradle refs:1 entry-flags:uRPF-exempt", fib)
            self.assertIn("via fd63:7261:646c:6500::c9 in fib:", fib)
            self.assertIn("SR: Segment List index:", fib)
            self.assertEqual(self.segments(show), ["fcbb:bb02:3:40::"])

        # another source: the one policy there is is made again, and the
        # routes find it
        self.ok("source", "fcbb:bb02:1::1")
        self.assertIn("EncapSrcIP: fcbb:bb02:1::1", self.vapi.cli("show sr policies"))
        self.assertEqual(
            self.segments("show ip fib table 2010 10.201.0.0/24"), ["fcbb:bb02:3:40::"]
        )

        # two of them are a group
        self.ok("nexthop", "202", "seg", "fcbb:bb02:2::", "seg", "fcbb:bb02:3:40::")
        self.ok("group", "210", "201", "202")
        self.ok("route", "add", "10.202.0.0/24", "210", "group", "table", "2010")
        self.assertIn(
            "buckets:2", self.vapi.cli("show ip fib table 2010 10.202.0.0/24")
        )
        self.assertEqual(
            self.segments("show ip fib table 2010 10.202.0.0/24"),
            ["fcbb:bb02:2::, fcbb:bb02:3:40::", "fcbb:bb02:3:40::"],
        )

        # segments which are inserted: an IPv6 packet has the header for them
        self.ok(
            "nexthop", "203", "seg", "fcbb:bb02:2::", "seg", "fcbb:bb02:3::",
            "mode", "insert",
        )  # fmt: skip
        self.ok("route", "add", "2001:db8:203::/64", "203")
        self.assertIn("Behavior: SRH insertion", self.vapi.cli("show sr policies"))
        self.assertEqual(
            self.segments("show ip6 fib 2001:db8:203::/64"),
            ["fcbb:bb02:2::, fcbb:bb02:3::"],
        )
        self.refused(3, "route", "add", "10.203.0.0/24", "203")
        # and a labelled packet is not given segments
        self.refused(12, "ilm", "add", "20100", "201", "swap")

        dump = self.ok("dump", "srv6")
        self.assertIn("segs id 201 encaps fcbb:bb02:3:40::\n", dump)
        self.assertIn("segs id 202 encaps fcbb:bb02:2:: fcbb:bb02:3:40::\n", dump)
        self.assertIn("segs id 203 insert fcbb:bb02:2:: fcbb:bb02:3::\n", dump)
        shown = self.vapi.cli("show cradle nexthops")
        self.assertIn("nexthop 201: via fe80::1 segs fcbb:bb02:3:40:: encaps", shown)
        mid = self.stats()
        self.assertEqual(mid["srv6_nexthops"], before["srv6_nexthops"] + 3)

        # other segments: the routes which are there go through them
        self.ok("nexthop", "201", "seg", "fcbb:bb02:4:40::")
        self.assertEqual(
            self.segments("show ip6 fib table 2010 2001:db8:201::/64"),
            ["fcbb:bb02:4:40::"],
        )
        self.assertEqual(
            self.segments("show ip fib table 2010 10.202.0.0/24"),
            ["fcbb:bb02:2::, fcbb:bb02:3:40::", "fcbb:bb02:4:40::"],
        )
        # and the same again: the policy stays
        adds = self.stats()["srv6_nexthop_adds"]
        self.ok("nexthop", "201", "seg", "fcbb:bb02:4:40::")
        self.assertEqual(self.stats()["srv6_nexthop_adds"], adds)

        # INVALID_ARGUMENT: more segments than a nexthop takes, and one which
        # is no IPv6 address
        many = [w for i in range(17) for w in ("seg", f"fcbb:bb02:{i + 16:x}::")]
        self.refused(3, "nexthop", "204", *many)
        self.refused(3, "nexthop", "204", "seg", "10.255.0.4")

        # FAILED_PRECONDITION: the address the nexthop would have is a route.
        # The nexthop is kept, and a route through it is refused.
        self.ok("nexthop", "206", "via", "2001:db8:206::1")
        self.ok("route", "add", "fd63:7261:646c:6500::cd/128", "206")
        refusal = self.refused(9, "nexthop", "205", "seg", "fcbb:bb02:5::")
        self.assertIn("srv6-bsid-prefix", refusal)
        self.refused(9, "route", "add", "10.205.0.0/24", "205")
        self.assertIn(
            "nexthop 205: segs fcbb:bb02:5:: encaps, which VPP did not take",
            self.vapi.cli("show cradle nexthops"),
        )
        # the route out of the way, the nexthop set again is taken
        self.ok("route", "del", "fd63:7261:646c:6500::cd/128")
        self.ok("nexthop", "205", "seg", "fcbb:bb02:5::")
        self.ok("route", "add", "10.205.0.0/24", "205")
        self.assertEqual(self.segments("show ip fib 10.205.0.0/24"), ["fcbb:bb02:5::"])

        # without its segments the nexthop has no policy any more
        self.ok("route", "del", "10.205.0.0/24")
        self.ok("nexthop", "205", "via", "2001:db8:205::1")
        self.assertNotIn("6500::cd", self.vapi.cli("show sr policies"))
        self.assertNotIn("segs id 205", self.ok("dump", "srv6"))

        for prefix in ("10.201.0.0/24", "2001:db8:201::/64", "10.202.0.0/24"):
            self.ok("route", "del", prefix, "table", "2010")
        self.ok("route", "del", "2001:db8:203::/64")
        after = self.stats()
        self.assertEqual(after["srv6_nexthops"], before["srv6_nexthops"] + 3)
        self.assertEqual(
            after["srv6_nexthop_errors"], before["srv6_nexthop_errors"] + 1
        )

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
        self.ok("ilm", "add", "15100", "151", "swap", instance=5151)
        self.ok("ilm", "add", "15101", "152", "swap", instance=5151)
        self.ok("sid", "add", "fcbb:bb03:1:40::", "End.DT46", instance=5151)
        self.ok("sid", "add", "fcbb:bb03:1:41::", "End.DT4", instance=5151)
        self.ok("nexthop", "153", "seg", "fcbb:bb03:3:40::", instance=5151)
        self.ok("nexthop", "154", "seg", "fcbb:bb03:4:40::", instance=5151)
        self.ok("route", "add", "10.154.0.0/24", "153", instance=5151)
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
        # and one of the labels
        self.ok("nexthop", "161", "via", "10.255.0.51", instance=5152)
        self.ok("route", "add", "10.151.0.0/24", "161", instance=5152)
        self.ok("ilm", "add", "15100", "161", "swap", instance=5152)
        self.assertEqual(self.stats()["labels"], before["labels"])
        # one of the SIDs, and one of the nexthops with segments and its route
        self.ok("sid", "add", "fcbb:bb03:1:40::", "End.DT46", instance=5152)
        self.ok("nexthop", "153", "seg", "fcbb:bb03:3:40::", instance=5152)
        self.ok("route", "add", "10.154.0.0/24", "153", instance=5152)
        open_ = self.stats()
        self.assertEqual(open_["sids"], before["sids"])
        self.assertEqual(open_["srv6_nexthop_adds"], before["srv6_nexthop_adds"])

        # the end: what it did not send goes, with the table nothing is in;
        # a label and a SID count as routes
        out = self.ok("resync", "end", instance=5152)
        self.assertIn("removed 5 routes, 3 nexthops, 0 ports", out)
        after = self.stats()
        self.assertEqual(after["sids"], before["sids"] - 1)
        self.assertEqual(after["srv6_nexthops"], before["srv6_nexthops"] - 1)
        sids = self.vapi.cli("show sr localsids")
        self.assertIn("fcbb:bb03:1:40::/128", sids)
        self.assertNotIn("fcbb:bb03:1:41::/128", sids)
        policies = self.vapi.cli("show sr policies")
        self.assertIn("fcbb:bb03:3:40::", policies)
        self.assertNotIn("fcbb:bb03:4:40::", policies)
        self.assertEqual(
            self.segments("show ip fib 10.154.0.0/24"), ["fcbb:bb03:3:40::"]
        )
        self.assertEqual(after["labels"], before["labels"] - 1)
        self.assertIn("15100:eos/21", self.vapi.cli("show mpls fib 15100"))
        self.assertNotIn("15101:", self.vapi.cli("show mpls fib 15101"))
        self.assertEqual(after["routes4"], before["routes4"] - 2)
        self.assertEqual(after["routes6"], before["routes6"] - 1)
        self.assertEqual(after["tables"], before["tables"] - 1)
        self.assertEqual(after["resync_open"], 0)
        self.assertEqual(after["swept_routes"], before["swept_routes"] + 5)
        self.assertIn("cradle", self.vapi.cli("show ip fib 10.151.0.0/24"))
        self.assertNotIn("cradle refs", self.vapi.cli("show ip fib 10.152.0.0/24"))
        self.assertNotIn("cradle refs", self.vapi.cli("show ip6 fib 2001:db8:151::/64"))
        self.assertIn(
            "10.151.0.0/24 table 0 id 161", self.ok("dump", "ipv4", instance=5152)
        )

        # an end which no begin came before removes nothing
        self.assertIn("removed 0 routes", self.ok("resync", "end", instance=5152))
        self.assertEqual(self.stats()["routes4"], after["routes4"])

        self.ok("route", "del", "10.151.0.0/24", instance=5152)
        self.ok("ilm", "del", "15100", instance=5152)
        # the SID and the route through segments are left for the next test

    def test_z_new_client(self):
        """a client which knows no resync takes over: what was there goes"""
        # Named so that it runs last: from here on the plugin has a client
        # with a name, which stays.
        self.ok("nexthop", "141", "via", "10.255.0.41")
        self.ok("ilm", "add", "14100", "141", "swap")
        self.ok("sid", "add", "fcbb:bb04:1:40::", "End.DT46", "table", "1410")
        self.ok("nexthop", "143", "seg", "fcbb:bb04:3:40::")
        self.ok("route", "add", "10.143.0.0/24", "143", "table", "1410")
        self.assertIn("BSID:", self.vapi.cli("show sr policies"))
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
        self.assertEqual(after["labels"], 0)
        self.assertNotIn("14100:", self.vapi.cli("show mpls fib 14100"))
        # the SIDs and the policies of the nexthops with segments as well
        self.assertEqual(after["sids"], 0)
        self.assertEqual(after["srv6_nexthops"], 0)
        self.assertNotIn("Address:", self.vapi.cli("show sr localsids"))
        self.assertNotIn("BSID:", self.vapi.cli("show sr policies"))
        self.assertEqual(after["nexthops"], 1)
        self.assertEqual(after["flushes"], before["flushes"] + 1)
        self.assertEqual(
            after["flushed_routes"],
            before["flushed_routes"] + before["routes4"] + 20000,
        )
        self.assertEqual(after["client_sessions"], before["client_sessions"] + 1)
        self.assertNotIn("cradle refs", self.vapi.cli("show ip fib 1.0.0.0/24"))

        # the same name again, and a call without one: nothing is removed
        self.ok("route", "add", "10.140.0.0/24", "142", instance=4242)
        self.assertEqual(self.stats(instance=4242)["routes4"], 1)
        self.assertEqual(self.stats()["routes4"], 1)
        self.assertEqual(self.stats()["flushes"], after["flushes"])

        # another name: again
        self.ok("nexthop", "143", "via", "10.255.0.43", instance=4243)
        self.assertEqual(self.stats(instance=4243)["routes4"], 0)
        self.assertNotIn("cradle refs", self.vapi.cli("show ip fib 10.140.0.0/24"))


if __name__ == "__main__":
    unittest.main(testRunner=VppTestRunner)
