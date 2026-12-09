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

    extra_vpp_plugin_config = [
        "plugin cradle_plugin.so { enable }",
        # the tunnels of a bridge domain with a VNI are its
        "plugin vxlan_plugin.so { enable }",
    ]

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

        # INVALID_ARGUMENT into no bridge domain and a reserved label,
        # NOT_FOUND a nexthop which was never set
        self.refused(3, "ilm", "add", "18005", "183", "pop-l2")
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

        # the SID of a bridge domain names one, and the SID of a
        # cross-connect is made with it: see test_bridge_srv6
        e = self.refused(3, "sid", "add", "fcbb:bb01:1:50::", "End.DT2U")
        self.assertIn("0 is not the id of a bridge domain", e)
        e = self.refused(3, "sid", "add", "fcbb:bb01:1:54::", "End.DX2")
        self.assertIn("End.DX2 is the SID of a cross-connect, and is set with it", e)
        # UNIMPLEMENTED: a micro-SID with a table, a number which is no
        # behaviour, a flavor VPP does not do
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
        self.assertNotIn("end-dt46", self.vapi.cli("show ip6 fib fcbb:bb01:1:40::/128"))
        after = self.stats()
        self.assertEqual(after["sids"], before["sids"])
        self.assertEqual(after["sid_dels"], before["sid_dels"] + 6)
        self.assertEqual(after["sid_dels_absent"], before["sid_dels_absent"] + 1)
        self.assertEqual(after["sid_errors"], before["sid_errors"] + 9)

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

    def l2(self, line):
        """the line of "show cradle l2" which begins like this, without its indent"""
        for l in self.vapi.cli("show cradle l2").splitlines():
            if l.strip().startswith(line):
                return l.strip()
        return None

    def test_bridge(self):
        """a bridge domain with a VNI has a tunnel to each VTEP it knows of"""
        before = self.stats()

        # What is behind a VTEP and what is flooded to it is kept, and there
        # is no tunnel yet: the bridge domain has no VNI, this VTEP no address.
        self.ok("fdb", "add", "02:00:00:00:00:02", "100", "vtep", "192.0.2.2")
        self.ok("slot", "add", "100", "vtep", "192.0.2.2")
        self.ok("fdb", "add", "02:00:00:00:00:03", "100", "vtep", "192.0.2.3")
        self.assertEqual(
            self.l2("bridge domain 100:").split(", ", 1)[1],
            "0 ports, 0 named, 2 remotes, 2 addresses set",
        )
        self.assertEqual(
            self.l2("VTEP 192.0.2.2:"), "VTEP 192.0.2.2: no tunnel, 1 addresses, a slot"
        )
        self.ok("vni", "set", "100", "100")
        self.assertEqual(
            self.l2("VTEP 192.0.2.3:"), "VTEP 192.0.2.3: no tunnel, 1 addresses"
        )
        self.assertNotIn("vni 100", self.vapi.cli("show vxlan tunnel"))
        self.assertIn("100", self.vapi.cli("show bridge-domain"))

        # with both, a tunnel for each: of the bridge domain, in the group
        # of the tunnels, and flooded to if a slot names it
        self.ok("vtep", "192.0.2.1")
        self.assertIn("VTEP source 192.0.2.1", self.vapi.cli("show cradle l2"))
        tunnels = self.vapi.cli("show vxlan tunnel")
        self.assertIn("src 192.0.2.1 dst 192.0.2.2 src_port 4789", tunnels)
        self.assertIn("src 192.0.2.1 dst 192.0.2.3 src_port 4789", tunnels)
        self.assertEqual(tunnels.count("vni 100"), 2)
        flooded = self.l2("VTEP 192.0.2.2:")
        other = self.l2("VTEP 192.0.2.3:")
        self.assertRegex(
            flooded, r": vxlan_tunnel\d+, 1 addresses, a slot, flooded to$"
        )
        self.assertRegex(other, r": vxlan_tunnel\d+, 1 addresses$")
        flooded = re.search(r"vxlan_tunnel\d+", flooded).group(0)
        other = re.search(r"vxlan_tunnel\d+", other).group(0)
        bd = self.vapi.cli("show bridge-domain 100 detail")
        self.assertRegex(bd, rf"{flooded} +\d+ +\d+ +1 +- +\*")
        self.assertRegex(bd, rf"{other} +\d+ +\d+ +1 +- +-")
        # an address is not static: one which is learned on a port takes
        # its place, as a host which moved here has to
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"02:00:00:00:00:02 .* no +- +- +- +{flooded}")
        self.assertRegex(fib, rf"02:00:00:00:00:03 .* no +- +- +- +{other}")
        stats = self.stats()
        self.assertEqual(stats["l2_tunnels"], before["l2_tunnels"] + 2)
        self.assertEqual(stats["l2_tunnel_adds"], before["l2_tunnel_adds"] + 2)
        self.assertEqual(stats["fdb"], before["fdb"] + 2)

        dump = self.ok("dump", "l2")
        self.assertIn(
            "fdb 02:00:00:00:00:02 bd 100 ifindex 0 flags 6 remote 192.0.2.2", dump
        )
        self.assertIn(
            "fdb 02:00:00:00:00:03 bd 100 ifindex 0 flags 6 remote 192.0.2.3", dump
        )
        fdb = self.vapi.cli("show cradle fdb")
        self.assertIn("bridge domain 100: 02:00:00:00:00:02 at VTEP 192.0.2.2", fdb)

        # the same again changes nothing in VPP
        self.ok("fdb", "add", "02:00:00:00:00:02", "100", "vtep", "192.0.2.2")
        self.ok("vni", "set", "100", "100")
        self.ok("vtep", "192.0.2.1")
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])

        # The slot goes, and the address of all ones names the other VTEP:
        # zebra-rs says where to flood to either way.
        self.ok("slot", "del", "100", "vtep", "192.0.2.2")
        self.ok("fdb", "add", "ff:ff:ff:ff:ff:ff", "100", "vtep", "192.0.2.3")
        bd = self.vapi.cli("show bridge-domain 100 detail")
        self.assertRegex(bd, rf"{flooded} +\d+ +\d+ +1 +- +-")
        self.assertRegex(bd, rf"{other} +\d+ +\d+ +1 +- +\*")
        self.assertNotIn("ff:ff:ff:ff:ff:ff", self.vapi.cli("show l2fib all"))
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])

        # An address which moves to another VTEP: the one nothing is behind
        # any more goes, with its tunnel.
        self.ok("fdb", "add", "02:00:00:00:00:02", "100", "vtep", "192.0.2.3")
        self.assertIsNone(self.l2("VTEP 192.0.2.2:"))
        self.assertRegex(
            self.vapi.cli("show l2fib all"), rf"02:00:00:00:00:02 .* {other}"
        )
        self.assertNotIn("dst 192.0.2.2 ", self.vapi.cli("show vxlan tunnel"))
        self.assertEqual(self.stats()["l2_tunnel_dels"], before["l2_tunnel_dels"] + 1)

        # another address of this VTEP: every tunnel is made again
        self.ok("vtep", "192.0.2.9")
        tunnels = self.vapi.cli("show vxlan tunnel")
        self.assertIn("src 192.0.2.9 dst 192.0.2.3", tunnels)
        self.assertNotIn("src 192.0.2.1 ", tunnels)
        self.assertRegex(
            self.vapi.cli("show l2fib all"), r"02:00:00:00:00:02 .* vxlan_tunnel"
        )

        # an address which is not there is not an error
        self.ok("fdb", "del", "02:00:00:00:00:77", "100")
        self.ok("fdb", "del", "02:00:00:00:00:02", "100")
        self.ok("fdb", "del", "02:00:00:00:00:03", "100")
        self.assertIsNotNone(self.l2("VTEP 192.0.2.3:"))
        self.ok("fdb", "del", "ff:ff:ff:ff:ff:ff", "100")
        self.assertIsNone(self.l2("VTEP 192.0.2.3:"))
        self.assertNotIn("vni 100", self.vapi.cli("show vxlan tunnel"))

        # the bridge domain stays for its VNI, and goes with it
        self.assertIsNotNone(self.l2("bridge domain 100:"))
        self.ok("vni", "del", "100")
        self.assertIsNone(self.l2("bridge domain 100:"))
        after = self.stats()
        self.assertEqual(after["bridge_domains"], before["bridge_domains"])
        self.assertEqual(after["l2_tunnels"], before["l2_tunnels"])
        self.assertEqual(after["l2_tunnel_errors"], before["l2_tunnel_errors"])
        self.assertEqual(after["fdb"], before["fdb"])

    def test_bridge_mpls(self):
        """a PE is an MPLS tunnel of the bridge domain, and a label is popped into it"""
        before = self.stats()

        # The label of an EVPN instance. The frame under it comes in at an
        # interface which the bridge domain has for that: of no PE, and in
        # the group of the tunnels.
        self.ok("nexthop", "221")
        self.ok("ilm", "add", "22100", "221", "pop-l2", "table", "200")
        line = self.l2("bridge domain 200:")
        self.assertRegex(line, r", 1 labels at loop\d+$")
        rx = re.search(r"loop\d+", line).group(0)
        fib = self.vapi.cli("show mpls fib 22100")
        self.assertIn(f"{rx}-rx-dpo: ethernet", fib)
        # a second label says more of where a frame is from, and one which
        # says nothing comes in at the same interface
        self.assertRegex(fib, rf"cradle-mpls-pop-l2: bridge domain index \d+, at {rx}")
        self.assertIn(f"l2 bridge {rx} bd_id 200 shg 1", self.vapi.cli("show mode"))
        self.assertRegex(
            self.vapi.cli("show bridge-domain 200 detail"), rf"{rx} +\d+ +\d+ +1 +- +-"
        )
        self.assertIn("label 22100 pop_l2 id 221 table 200", self.ok("dump", "mpls"))
        # another label of the same bridge domain: the same interface
        self.ok("ilm", "add", "22101", "221", "pop-l2", "table", "200")
        self.assertRegex(self.l2("bridge domain 200:"), rf", 2 labels at {rx}$")
        self.assertIn(f"{rx}-rx-dpo: ethernet", self.vapi.cli("show mpls fib 22101"))
        self.assertEqual(self.stats()["l2_tunnels"], before["l2_tunnels"])

        # A PE with its label: a tunnel to its address, by the routes of the
        # default table, under that label. Nothing else is needed for it.
        self.ok(
            "fdb",
            "add",
            "02:00:00:00:20:02",
            "200",
            "pe",
            "192.0.2.202",
            "label",
            "20200",
        )
        self.ok("slot", "add", "200", "pe", "192.0.2.202", "label", "20200")
        self.ok(
            "fdb",
            "add",
            "02:00:00:00:20:03",
            "200",
            "pe",
            "192.0.2.203",
            "label",
            "20300",
        )
        flooded = self.l2("PE 192.0.2.202 label 20200:")
        other = self.l2("PE 192.0.2.203 label 20300:")
        self.assertRegex(flooded, r": mpls-tunnel\d+, 1 addresses, a slot, flooded to$")
        self.assertRegex(other, r": mpls-tunnel\d+, 1 addresses$")
        flooded = re.search(r"mpls-tunnel\d+", flooded).group(0)
        other = re.search(r"mpls-tunnel\d+", other).group(0)
        tunnels = self.vapi.cli("show mpls tunnel")
        self.assertIn("via 192.0.2.202 in fib:0", tunnels)
        self.assertIn("labels:[[20200 pipe ttl:255 exp:0]]", tunnels)
        self.assertIn("labels:[[20300 pipe ttl:255 exp:0]]", tunnels)
        bd = self.vapi.cli("show bridge-domain 200 detail")
        self.assertRegex(bd, rf"{flooded} +\d+ +\d+ +1 +- +\*")
        self.assertRegex(bd, rf"{other} +\d+ +\d+ +1 +- +-")
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"02:00:00:00:20:02 .* no +- +- +- +{flooded}")
        self.assertRegex(fib, rf"02:00:00:00:20:03 .* no +- +- +- +{other}")
        stats = self.stats()
        self.assertEqual(stats["l2_tunnels"], before["l2_tunnels"] + 2)
        self.assertEqual(stats["fdb"], before["fdb"] + 2)
        self.assertIn(
            "fdb 02:00:00:00:20:02 bd 200 ifindex 0 flags 10 remote 192.0.2.202",
            self.ok("dump", "l2"),
        )
        self.assertIn(
            "bridge domain 200: 02:00:00:00:20:02 at PE 192.0.2.202 label 20200",
            self.vapi.cli("show cradle fdb"),
        )

        # the address of this VTEP is nothing a tunnel to a PE is made of
        self.ok("vtep", "192.0.2.201")
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])
        self.assertEqual(
            self.l2("PE 192.0.2.203 label 20300:").split(":")[1].split(",")[0].strip(),
            other,
        )

        # A PE under another label is another remote. Its slot is deleted
        # without the label, which a client which withdraws it may not have:
        # the slots of the PE under every label go.
        self.ok("slot", "add", "200", "pe", "192.0.2.202", "label", "20201")
        self.assertRegex(
            self.l2("PE 192.0.2.202 label 20201:"),
            r": mpls-tunnel\d+, 0 addresses, a slot, flooded to$",
        )
        self.ok("slot", "del", "200", "pe", "192.0.2.202")
        self.assertIsNone(self.l2("PE 192.0.2.202 label 20201:"))
        self.assertRegex(
            self.l2("PE 192.0.2.202 label 20200:"), r": mpls-tunnel\d+, 1 addresses$"
        )
        self.assertRegex(
            self.vapi.cli("show bridge-domain 200 detail"),
            rf"{flooded} +\d+ +\d+ +1 +- +-",
        )
        # one which is not there is not an error
        self.ok("slot", "del", "200", "pe", "192.0.2.202")
        self.ok("slot", "del", "200", "pe", "192.0.2.209", "label", "20900")

        # a label moves to another bridge domain, and becomes one of a table
        self.ok("ilm", "add", "22101", "221", "pop-l2", "table", "201")
        self.assertRegex(self.l2("bridge domain 200:"), rf", 1 labels at {rx}$")
        line = self.l2("bridge domain 201:")
        self.assertRegex(line, r", 1 labels at loop\d+$")
        rx2 = re.search(r"loop\d+", line).group(0)
        self.assertIn(f"{rx2}-rx-dpo: ethernet", self.vapi.cli("show mpls fib 22101"))
        self.ok("ilm", "add", "22101", "221", "pop-l3")
        self.assertIsNone(self.l2("bridge domain 201:"))
        self.assertNotIn("rx-dpo", self.vapi.cli("show mpls fib 22101"))
        self.assertNotIn(rx2, self.vapi.cli("show interface"))
        self.ok("ilm", "del", "22101")

        # what is refused, and said
        mac = "02:00:00:00:20:09"
        e = self.refused(3, "ilm", "add", "22102", "221", "pop-l2", "table", "0")
        self.assertIn("label 22102: 0 is not the id of a bridge domain", e)
        e = self.refused(3, "fdb", "add", mac, "200", "pe", "192.0.2.202", "label", "3")
        self.assertIn("label 3: reserved, or not a label of 20 bits", e)
        e = self.refused(3, "fdb", "add", mac, "200", "pe", "0.0.0.0", "label", "20200")
        self.assertIn("0.0.0.0 is not the address of a PE", e)
        self.assertEqual(self.stats()["fdb"], stats["fdb"])

        # The tunnels go with what is behind them, and the bridge domain
        # stays for its label and goes with it.
        self.ok("fdb", "del", "02:00:00:00:20:02", "200")
        self.ok("fdb", "del", "02:00:00:00:20:03", "200")
        self.assertIn("No MPLS tunnels", self.vapi.cli("show mpls tunnel"))
        self.assertRegex(self.l2("bridge domain 200:"), rf", 1 labels at {rx}$")
        self.ok("ilm", "del", "22100")
        self.assertIsNone(self.l2("bridge domain 200:"))
        self.assertNotIn(rx, self.vapi.cli("show interface"))
        after = self.stats()
        for k in "bridge_domains", "l2_tunnels", "l2_tunnel_errors", "fdb", "labels":
            self.assertEqual(after[k], before[k], k)
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"] + 3)
        self.assertEqual(after["l2_tunnel_dels"], before["l2_tunnel_dels"] + 3)

    def test_bridge_refused(self):
        """what VPP cannot do with a bridge domain is refused, and said"""
        mac = "02:00:00:00:00:02"
        before = self.stats()
        e = self.refused(3, "fdb", "add", mac, "100", "sid", "192.0.2.1")
        self.assertIn("a SID is an IPv6 address", e)
        e = self.refused(3, "fdb", "add", mac, "100", "esi", "00:11:22")
        self.assertIn("ESI '00:11:22' is not the identifier of an Ethernet segment", e)
        e = self.refused(3, "slot", "add", "100", "sid", "192.0.2.1")
        self.assertIn("a SID is an IPv6 address", e)
        # a frame to a group is flooded: there is no one place it is at
        e = self.refused(
            3, "fdb", "add", "01:00:5e:00:00:01", "100", "vtep", "192.0.2.2"
        )
        self.assertIn("is the address of a group", e)
        # the bridge domain 0 of VPP is the one which bridges nothing
        e = self.refused(3, "fdb", "add", mac, "0", "vtep", "192.0.2.2")
        self.assertIn("0 is not the id of a bridge domain", e)
        e = self.refused(3, "vni", "set", "100", "0")
        self.assertIn("0 is not the id of a bridge domain", e)
        # a port is an interface linux-cp has a pair for: none here
        e = self.refused(9, "fdb", "local", mac, "100", "e1")
        self.assertIn("e1 is not a port of bridge domain 100", e)
        self.refused(9, "port", "bridge", "e1", "100")
        # nothing is left of a call which was refused
        after = self.stats()
        self.assertEqual(after["bridge_domains"], before["bridge_domains"])
        self.assertEqual(after["l2_remotes"], before["l2_remotes"])
        self.assertEqual(after["fdb"], before["fdb"])

    def test_bridge_srv6(self):
        """a bridge domain over SRv6 has SIDs of its own and a relay to each SID it knows of"""
        bd, mac, leaf = "600", "02:00:00:00:60:02", "02:00:00:00:60:03"
        before = self.stats()
        n_relays = re.search(
            r"relays: (\d+),", self.vapi.cli("show cradle relays")
        ).group(1)

        def relay(line):
            return re.search(r": (cradle-relay\d+)", self.l2(line)).group(1)

        # The SIDs of this router for the bridge domain, which is made for
        # them: what is sent to either comes in at one relay of the bridge
        # domain, and each frame says who sent it.
        self.ok("source", "fc00:1::1")
        self.ok("sid", "add", "fc00:1:0:100::", "End.DT2U", "table", bd)
        self.ok("sid", "add", "fc00:1:0:101::/64", "End.DT2M", "table", bd, "arg", "16")
        line = self.l2(f"bridge domain {bd}:")
        self.assertRegex(
            line, r"0 remotes, 0 addresses set, 2 SIDs at cradle-relay\d+$"
        )
        rx = re.search(r"cradle-relay\d+$", line).group(0)
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"  {rx}: to nothing, drops everything", relays)
        self.assertIn(f"  {rx}: core, as each frame says", relays)
        sids = self.vapi.cli("show sr localsids")
        self.assertRegex(sids, r"Behavior:\s+cradle.dt2")
        self.assertRegex(sids, rf"Bridge domain: {bd}\n")
        self.assertIn(f"Bridge domain: {bd}, an argument of 16 bits", sids)
        self.assertIn(
            f"cradle-srv6-end-dt2: bridge domain index",
            self.vapi.cli("show ip6 fib fc00:1:0:101::/64"),
        )
        shown = self.vapi.cli("show cradle sids")
        self.assertIn(f"SID fc00:1:0:100::/128 End.DT2U bridge domain {bd}", shown)
        self.assertIn(
            f"SID fc00:1:0:101::/64 End.DT2M bridge domain {bd} argument 16 bits", shown
        )
        dump = self.ok("dump", "srv6")
        self.assertIn(f"sid fc00:1:0:100::/128 End.DT2U flavors 0 table {bd}", dump)
        self.assertIn(f"sid fc00:1:0:101::/64 End.DT2M flavors 0 table {bd}", dump)
        # set again as it is, it stays
        self.ok("sid", "add", "fc00:1:0:101::/64", "End.DT2M", "table", bd, "arg", "16")
        self.assertRegex(self.l2(f"bridge domain {bd}:"), rf"2 SIDs at {rx}$")
        mid = self.stats()
        self.assertEqual(mid["sids"], before["sids"] + 2)
        self.assertEqual(mid["bridge_domains"], before["bridge_domains"] + 1)

        # What is behind a SID of another router and what is flooded to
        # one: a relay each, which puts the frame in a packet to the SID.
        # There is no tunnel of VPP, and nothing to wait for.
        self.ok("slot", "add", bd, "sid", "fc00:2:0:101::")
        self.ok("fdb", "add", mac, bd, "sid", "fc00:2:0:100::")
        self.assertRegex(
            self.l2("SID fc00:2:0:101:::"),
            r": cradle-relay\d+, 0 addresses, a slot, flooded to$",
        )
        self.assertRegex(
            self.l2("SID fc00:2:0:100:::"), r": cradle-relay\d+, 1 addresses$"
        )
        slot, at = relay("SID fc00:2:0:101:::"), relay("SID fc00:2:0:100:::")
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"  {slot}: to SID fc00:2:0:101::\n", relays)
        self.assertIn(f"  {at}: to SID fc00:2:0:100::\n", relays)
        detail = self.vapi.cli(f"show bridge-domain {bd} detail")
        self.assertRegex(detail, rf"{slot} +\d+ +\d+ +1 +- +\*")
        self.assertRegex(detail, rf"{at} +\d+ +\d+ +1 +- +-")
        self.assertRegex(detail, rf"{rx} +\d+ +\d+ +1 +- +-")
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* {at} ")
        self.assertIn(
            f"bridge domain {bd}: {mac} at SID fc00:2:0:100::",
            self.vapi.cli("show cradle fdb"),
        )
        self.assertIn(
            f"fdb {mac} bd {bd} ifindex 0 flags 2 remote fc00:2:0:100::",
            self.ok("dump", "l2"),
        )
        mid = self.stats()
        self.assertEqual(mid["l2_remotes"], before["l2_remotes"] + 2)
        self.assertEqual(mid["l2_tunnels"], before["l2_tunnels"] + 2)

        # E-Tree. An address of a leaf of the other router is behind a
        # relay which sends on nothing of a leaf. The frames of the leaves
        # here which are flooded go to the SID with the argument the other
        # router gave for its leaves, and the other slot gets the rest.
        self.ok("fdb", "add", leaf, bd, "sid", "fc00:2:0:100::", "leaf")
        self.ok("etree", "leaf-arg", "7")
        self.ok(
            "slot", "add", bd, "sid", "fc00:2:0:101::", "leaf-sid", "fc00:2:0:101:9::"
        )
        self.assertIn("argument of the leaves 7", self.vapi.cli("show cradle l2"))
        self.assertRegex(
            self.l2("SID fc00:2:0:101::, of the leaves:"),
            r": cradle-relay\d+, 0 addresses, a slot, flooded to through cradle-relay\d+$",
        )
        self.assertRegex(
            self.l2("SID fc00:2:0:101:::"), r"flooded to through cradle-relay\d+$"
        )
        leaves = relay("SID fc00:2:0:101::, of the leaves:")
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"  {leaves}: to SID fc00:2:0:101:9::\n", relays)
        self.assertRegex(relays, rf"cradle-relay\d+: to {leaves}, only-leaf\n")
        self.assertRegex(relays, rf"cradle-relay\d+: to {slot}, not-leaf\n")
        self.assertRegex(relays, rf"cradle-relay\d+: to {at}, not-leaf\n")
        self.assertIn(
            f"bridge domain {bd}: {leaf} at SID fc00:2:0:100::, of a leaf",
            self.vapi.cli("show cradle fdb"),
        )
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{leaf} .* cradle-relay")
        self.assertNotRegex(self.vapi.cli("show l2fib all"), rf"{leaf} .* {at} ")
        self.assertIn(
            f"fdb {leaf} bd {bd} ifindex 0 flags 66 remote fc00:2:0:100::",
            self.ok("dump", "l2"),
        )
        # the other router gives another argument: the relay sends there
        self.ok(
            "slot", "add", bd, "sid", "fc00:2:0:101::", "leaf-sid", "fc00:2:0:101:8::"
        )
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"  {leaves}: to SID fc00:2:0:101:8::\n", relays)
        self.assertNotIn("fc00:2:0:101:9::", relays)
        # a router which says it has roots alone gets nothing of a leaf
        self.ok("etree", "root-only", "fc00:3:0:101::", "0", "on")
        self.ok("slot", "add", bd, "sid", "fc00:3:0:101::")
        self.assertIn(
            "fc00:3:0:101:: gets nothing of a leaf", self.vapi.cli("show cradle l2")
        )
        self.assertRegex(
            self.l2("SID fc00:3:0:101:::"), r"flooded to through cradle-relay\d+$"
        )
        self.ok("etree", "root-only", "fc00:3:0:101::", "0", "off")
        self.assertRegex(self.l2("SID fc00:3:0:101:::"), r", a slot, flooded to$")
        mid = self.stats()
        self.assertEqual(mid["l2_remotes"], before["l2_remotes"] + 4)
        self.assertEqual(mid["l2_tunnels"], before["l2_tunnels"] + 4)
        self.assertEqual(mid["etree_filters"], before["etree_filters"] + 1)

        # the address the packets are sent from changes: the relays stay
        relays = self.vapi.cli("show cradle relays")
        self.ok("source", "fc00:1::9")
        self.assertEqual(self.vapi.cli("show cradle relays"), relays)
        self.assertEqual(self.stats()["l2_tunnel_adds"], mid["l2_tunnel_adds"])

        # what is refused
        e = self.refused(
            3, "slot", "add", bd, "vtep", "fc00:2:0:101::", "leaf-sid", "fc00::1"
        )
        self.assertIn("etree_leaf_sid is of a slot to a SID", e)
        e = self.refused(
            3, "slot", "add", bd, "sid", "fc00:2:0:101::", "leaf-sid", "192.0.2.1"
        )
        self.assertIn("etree_leaf_sid '192.0.2.1' is not a SID", e)
        e = self.refused(
            3, "sid", "add", "fc00:1:0:102::/120", "End.DT2M", "table", bd, "arg", "16"
        )
        self.assertIn("an argument of 16 bits behind a SID of 120 bits", e)

        # The slot of the leaves is deleted with any word for their SID. The
        # bridge domain stays while it has a SID, and goes with the last.
        self.ok("slot", "del", bd, "sid", "fc00:2:0:101::", "leaf-sid", "x")
        self.assertIsNone(self.l2("SID fc00:2:0:101::, of the leaves:"))
        self.assertRegex(self.l2("SID fc00:2:0:101:::"), r", a slot, flooded to$")
        self.ok("slot", "del", bd, "sid", "fc00:2:0:101::")
        self.ok("slot", "del", bd, "sid", "fc00:3:0:101::")
        self.ok("fdb", "del", mac, bd)
        self.ok("fdb", "del", leaf, bd)
        self.ok("sid", "del", "fc00:1:0:100::")
        self.assertRegex(
            self.l2(f"bridge domain {bd}:"),
            rf"0 remotes, 0 addresses set, 1 SIDs at {rx}$",
        )
        self.ok("sid", "del", "fc00:1:0:101::/64")
        self.assertIsNone(self.l2(f"bridge domain {bd}:"))
        self.assertNotIn("fc00:1:0:10", self.vapi.cli("show sr localsids"))
        self.ok("etree", "leaf-arg", "0")
        self.ok("source", "::")
        after = self.stats()
        for name in (
            "sids",
            "bridge_domains",
            "l2_remotes",
            "l2_tunnels",
            "etree_filters",
        ):
            self.assertEqual(after[name], before[name], name)
        self.assertEqual(after["l2_tunnel_errors"], before["l2_tunnel_errors"])
        self.assertIn(f"relays: {n_relays},", self.vapi.cli("show cradle relays"))

    def test_es(self):
        """an Ethernet segment is kept: its ports, its other routers, where this one is not the forwarder"""
        esi = "00:11:22:33:44:55:66:77:88:99"
        before = self.stats()

        # The ports are named before they are there, as those of a bridge
        # domain are: there is nothing in VPP for the segment until one is.
        self.ok("es", "set", esi, "e1", "e2")
        self.ok("es", "role", esi, "100", "non-df")
        self.ok("es", "role", esi, "200", "non-df", "single-active")
        self.ok("es", "peers", esi, "192.0.2.2", "192.0.2.3")
        self.assertRegex(
            self.l2(f"segment {esi}:"),
            r": index \d+, ports e1 e2, peers 192.0.2.2 \(\d+\) 192.0.2.3 \(\d+\)$",
        )
        show = self.vapi.cli("show cradle l2")
        self.assertIn("  bridge domain 100: not the designated forwarder\n", show)
        self.assertIn(
            "  bridge domain 200: not the designated forwarder, single-active\n", show
        )
        stats = self.stats()
        self.assertEqual(stats["es_segments"], before["es_segments"] + 1)
        self.assertEqual(stats["es_sets"], before["es_sets"] + 1)
        self.assertEqual(stats["es_roles"], before["es_roles"] + 2)
        self.assertEqual(stats["es_peers"], before["es_peers"] + 1)
        self.assertEqual(stats["es_ports"], before["es_ports"])
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))

        # The designated forwarder is the one nothing is said of. The
        # segment is set as a whole: its ports are the ones of the last call.
        self.ok("es", "role", esi, "100", "df")
        self.ok("es", "set", esi, "label", "77", "e2")
        self.ok("es", "peers", esi, "192.0.2.3")
        self.assertRegex(
            self.l2(f"segment {esi}:"),
            r": index \d+, label 77, ports e2, peers 192.0.2.3 \(\d+\)$",
        )
        show = self.vapi.cli("show cradle l2")
        self.assertNotIn("bridge domain 100: not the designated forwarder", show)
        self.assertIn("bridge domain 200: not the designated forwarder", show)

        # what is not the identifier of a segment
        e = self.refused(3, "es", "set", "00:11", "e1")
        self.assertIn("ESI '00:11' is not the identifier of an Ethernet segment", e)
        self.refused(3, "es", "role", esi + ":00", "100", "non-df")
        self.refused(3, "es", "peers", "", "192.0.2.2")
        self.refused(3, "es", "nhg", "00:11", "100")

        # A segment goes as a whole, and one which is not there is not an
        # error.
        self.ok("es", "del", esi)
        self.ok("es", "del", esi)
        self.assertIsNone(self.l2(f"segment {esi}:"))
        self.assertNotIn(
            "not the designated forwarder", self.vapi.cli("show cradle l2")
        )
        after = self.stats()
        self.assertEqual(after["es_segments"], before["es_segments"])
        self.assertEqual(after["es_errors"], before["es_errors"])
        self.assertEqual(after["bridge_domains"], before["bridge_domains"])

    def test_es_group(self):
        """an address behind a segment is behind the routers of the segment, while it has any"""
        esi = "00:11:22:33:44:55:66:77:88:aa"
        mac = "02:00:00:00:30:05"
        before = self.stats()
        self.ok("vni", "set", "300", "300")
        self.ok("vtep", "192.0.2.1")

        # The routers of a segment each have a tunnel as any other VTEP,
        # and are not flooded to for being of a segment. One interface of
        # the plugin stands for them all, in the group of the tunnels.
        self.ok("es", "nhg", esi, "300", "vtep", "192.0.2.32", "vtep", "192.0.2.33")
        group = self.l2(f"bridge domain 300, the routers of segment {esi}:")
        self.assertRegex(
            group,
            r": VTEP 192.0.2.32, VTEP 192.0.2.33, cradle-relay\d+, 2 with a tunnel, 0 addresses$",
        )
        relay = re.search(r"cradle-relay\d+", group).group(0)
        a = self.l2("VTEP 192.0.2.32:")
        b = self.l2("VTEP 192.0.2.33:")
        self.assertRegex(a, r": vxlan_tunnel\d+, 0 addresses, of 1 groups$")
        self.assertRegex(b, r": vxlan_tunnel\d+, 0 addresses, of 1 groups$")
        a = re.search(r"vxlan_tunnel\d+", a).group(0)
        b = re.search(r"vxlan_tunnel\d+", b).group(0)
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"{relay}: to one of {a} {b}\n", relays)
        # what comes in at a tunnel is from another router, and from that one
        self.assertRegex(relays, rf"{a}: core peer \d+")
        bd = self.vapi.cli("show bridge-domain 300 detail")
        self.assertRegex(bd, rf"{relay} +\d+ +\d+ +1 +- +-")
        self.assertRegex(bd, rf"{a} +\d+ +\d+ +1 +- +-")
        stats = self.stats()
        self.assertEqual(stats["es_groups"], before["es_groups"] + 1)
        self.assertEqual(stats["l2_tunnels"], before["l2_tunnels"] + 2)

        # An address behind the segment is at that interface, which sends
        # a frame to one of the routers. No router is named with it.
        self.ok("fdb", "add", mac, "300", "esi", esi)
        self.ok("fdb", "add", "02:00:00:00:30:06", "300", "vtep", "192.0.2.33")
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"{mac} .* no +- +- +- +{relay}")
        self.assertRegex(fib, rf"02:00:00:00:30:06 .* {b}")
        self.assertIn(
            f"bridge domain 300: {mac} at segment {esi}\n",
            self.vapi.cli("show cradle fdb"),
        )
        self.assertIn(f"fdb {mac} bd 300 ifindex 0 flags 18\n", self.ok("dump", "l2"))
        self.assertRegex(self.l2("VTEP 192.0.2.33:"), r", 1 addresses, of 1 groups$")
        # the same again changes nothing
        self.ok("fdb", "add", mac, "300", "esi", esi)
        self.ok("es", "nhg", esi, "300", "vtep", "192.0.2.32", "vtep", "192.0.2.33")
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])
        self.assertEqual(self.vapi.cli("show cradle relays"), relays)

        # A router leaves the segment: nothing is said of the address. The
        # router goes with its tunnel if nothing else is behind it.
        self.ok("es", "nhg", esi, "300", "vtep", "192.0.2.33")
        self.assertIsNone(self.l2("VTEP 192.0.2.32:"))
        self.assertIn(f"{relay}: to one of {b}\n", self.vapi.cli("show cradle relays"))
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* {relay}")
        self.assertRegex(
            self.l2(f"bridge domain 300, the routers of segment {esi}:"),
            r": VTEP 192.0.2.33, cradle-relay\d+, 1 with a tunnel, 1 addresses$",
        )

        # The last one leaves: the address is known and is nowhere, so a
        # frame to it is flooded as one to an address which is not known.
        self.ok("es", "nhg", esi, "300")
        self.assertNotIn(mac, self.vapi.cli("show l2fib all"))
        self.assertIn(
            f"bridge domain 300: {mac} at segment {esi}, not in VPP\n",
            self.vapi.cli("show cradle fdb"),
        )
        self.assertEqual(
            self.l2(f"bridge domain 300, the routers of segment {esi}:").split(": ")[1],
            "none, 0 with a tunnel, 1 addresses",
        )
        self.assertRegex(
            self.l2("VTEP 192.0.2.33:"), r": vxlan_tunnel\d+, 1 addresses$"
        )
        self.assertNotIn("cradle-relay", self.vapi.cli("show bridge-domain 300 detail"))

        # Of a segment which has one router at a time the first is the one
        # which gets every frame, and the address is in VPP again.
        self.ok(
            "es", "nhg", esi, "300", "single-active",
            "vtep", "192.0.2.34", "vtep", "192.0.2.32",
        )  # fmt: skip
        group = self.l2(f"bridge domain 300, the routers of segment {esi}:")
        self.assertRegex(
            group,
            r": VTEP 192.0.2.34, VTEP 192.0.2.32, single-active, cradle-relay\d+, 2 with",
        )
        relay = re.search(r"cradle-relay\d+", group).group(0)
        first = re.search(r"vxlan_tunnel\d+", self.l2("VTEP 192.0.2.34:")).group(0)
        self.assertIn(
            f"{relay}: to the first of {first} ", self.vapi.cli("show cradle relays")
        )
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* {relay}")

        # a router which has no tunnel is not one a frame is sent to
        self.ok("vni", "del", "300")
        self.assertNotIn(mac, self.vapi.cli("show l2fib all"))
        self.assertRegex(
            self.l2(f"bridge domain 300, the routers of segment {esi}:"),
            r", 0 with a tunnel, 1 addresses$",
        )
        self.assertRegex(
            self.vapi.cli("show cradle relays"), r"cradle-relay\d+: to nothing\n"
        )
        self.ok("vni", "set", "300", "300")
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* cradle-relay\d+")

        # A PE is a router of a segment as a VTEP is.
        self.ok("es", "nhg", esi, "300", "pe", "192.0.2.35", "30300")
        self.assertRegex(
            self.l2(f"bridge domain 300, the routers of segment {esi}:"),
            r": PE 192.0.2.35 label 30300, cradle-relay\d+, 1 with a tunnel, 1 addresses$",
        )
        self.assertRegex(
            self.vapi.cli("show cradle relays"), r"to one of mpls-tunnel\d+"
        )
        # And so is a SID, the End.DT2U SID of a router: a relay sends to it.
        self.ok("es", "nhg", esi, "300", "sid", "2001:db8::1")
        self.assertRegex(
            self.l2(f"bridge domain 300, the routers of segment {esi}:"),
            r": SID 2001:db8::1, cradle-relay\d+, 1 with a tunnel, 1 addresses$",
        )
        self.assertRegex(
            self.l2("SID 2001:db8::1:"), r": cradle-relay\d+, 0 addresses, of 1 groups$"
        )
        self.assertRegex(
            self.vapi.cli("show cradle relays"), r"to one of cradle-relay\d+\n"
        )
        self.assertRegex(self.vapi.cli("show cradle relays"), r": to SID 2001:db8::1\n")
        self.assertIsNone(self.l2("PE 192.0.2.35"))
        e = self.refused(3, "es", "nhg", esi, "300", "sid", "192.0.2.1")
        self.assertIn("a SID is an IPv6 address", e)
        self.ok("es", "nhg", esi, "300", "pe", "192.0.2.35", "30300")
        self.assertIsNone(self.l2("SID 2001:db8::1:"))
        self.assertRegex(
            self.l2(f"bridge domain 300, the routers of segment {esi}:"),
            r": PE 192.0.2.35 label 30300, cradle-relay\d+, 1 with a tunnel, 1 addresses$",
        )

        # The segment goes: so do its routers, and the address stays as one
        # which is nowhere until it is deleted or set anew.
        self.ok("es", "del", esi)
        self.assertNotIn(mac, self.vapi.cli("show l2fib all"))
        self.assertIsNone(self.l2("PE 192.0.2.35"))
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))
        self.ok("fdb", "add", mac, "300", "vtep", "192.0.2.33")
        self.assertIsNone(self.l2(f"bridge domain 300, the routers of segment {esi}:"))
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* vxlan_tunnel\d+")

        self.ok("fdb", "del", mac, "300")
        self.ok("fdb", "del", "02:00:00:00:30:06", "300")
        self.ok("vni", "del", "300")
        self.assertIsNone(self.l2("bridge domain 300:"))
        relays = self.vapi.cli("show cradle relays")
        self.assertIn("relays: 0,", relays)
        self.assertIn("origins: 0", relays)
        after = self.stats()
        self.assertEqual(after["es_groups"], before["es_groups"])
        self.assertEqual(after["es_segments"], before["es_segments"])
        self.assertEqual(after["l2_tunnels"], before["l2_tunnels"])
        self.assertEqual(after["l2_remotes"], before["l2_remotes"])
        self.assertEqual(after["bridge_domains"], before["bridge_domains"])
        self.assertEqual(after["fdb"], before["fdb"])
        self.assertEqual(after["l2_tunnel_errors"], before["l2_tunnel_errors"])

    def test_es_mpls(self):
        """the frames of a segment go to a PE of it under the label of the segment, and come so"""
        esi = "00:11:22:33:44:55:66:77:88:bb"
        before = self.stats()
        self.ok("nexthop", "231")
        self.ok("ilm", "add", "23100", "231", "pop-l2", "table", "310")
        self.ok("slot", "add", "310", "pe", "192.0.2.32", "label", "20320")
        self.ok("slot", "add", "310", "pe", "192.0.2.33", "label", "20330")
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))

        # The slot of a segment to a PE: a tunnel with the label the PE gave
        # for the segment under the one of the bridge domain. A relay is
        # flooded to in its place, which sends on the frames of the segment.
        self.ok(
            "slot", "add", "310", "pe", "192.0.2.32", "label", "20320",
            "esi", esi, "esi-label", "88",
        )  # fmt: skip
        mine = self.l2(f"PE 192.0.2.32 label 20320 and 88, of segment {esi}:")
        self.assertRegex(
            mine,
            r": mpls-tunnel\d+, 0 addresses, a slot, flooded to through cradle-relay\d+$",
        )
        self.assertIn(
            "labels:[[20320 pipe ttl:255 exp:0][88 pipe ttl:255 exp:0]]",
            self.vapi.cli("show mpls tunnel"),
        )
        segment = self.l2(f"segment {esi}:")
        self.assertRegex(segment, r": index \d+, not set, 1 slots$")
        index = re.search(r"index (\d+)", segment).group(1)
        # The slot of that PE which is of no segment gets the frames of
        # every other, through a relay too. The one of another PE is as it
        # was.
        plain = self.l2("PE 192.0.2.32 label 20320:")
        self.assertRegex(
            plain,
            r": mpls-tunnel\d+, 0 addresses, a slot, flooded to through cradle-relay\d+$",
        )
        self.assertRegex(
            self.l2("PE 192.0.2.33 label 20330:"),
            r": mpls-tunnel\d+, 0 addresses, a slot, flooded to$",
        )
        relays = self.vapi.cli("show cradle relays")
        for line, rule in ((mine, "only-segment"), (plain, "not-segment")):
            tunnel = re.search(r"mpls-tunnel\d+", line).group(0)
            gate = re.search(r"cradle-relay\d+", line).group(0)
            self.assertIn(f"{gate}: to {tunnel}, {rule} {index}\n", relays)
            bd = self.vapi.cli("show bridge-domain 310 detail")
            self.assertRegex(bd, rf"{gate} +\d+ +\d+ +1 +- +\*")
            self.assertRegex(bd, rf"{tunnel} +\d+ +\d+ +1 +- +-")
        stats = self.stats()
        self.assertEqual(stats["l2_tunnels"], before["l2_tunnels"] + 3)
        self.assertEqual(stats["es_segments"], before["es_segments"] + 1)

        # The same again changes nothing. A segment has one slot to a PE:
        # other labels take the place of the ones it had.
        self.ok(
            "slot", "add", "310", "pe", "192.0.2.32", "label", "20320",
            "esi", esi, "esi-label", "88",
        )  # fmt: skip
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])
        self.ok(
            "slot", "add", "310", "pe", "192.0.2.32", "label", "20320",
            "esi", esi, "esi-label", "89",
        )  # fmt: skip
        self.assertIsNone(
            self.l2(f"PE 192.0.2.32 label 20320 and 88, of segment {esi}:")
        )
        self.assertIsNotNone(
            self.l2(f"PE 192.0.2.32 label 20320 and 89, of segment {esi}:")
        )
        self.assertEqual(self.stats()["l2_tunnels"], stats["l2_tunnels"])
        self.assertRegex(
            self.l2("PE 192.0.2.32 label 20320:"), r"flooded to through cradle"
        )

        # The slot of the PE goes without that of the segment, and comes
        # back to what it was.
        self.ok("slot", "del", "310", "pe", "192.0.2.32")
        self.assertIsNone(self.l2("PE 192.0.2.32 label 20320:"))
        self.assertIsNotNone(
            self.l2(f"PE 192.0.2.32 label 20320 and 89, of segment {esi}:")
        )
        self.ok("slot", "add", "310", "pe", "192.0.2.32", "label", "20320")
        self.assertRegex(
            self.l2("PE 192.0.2.32 label 20320:"), r"flooded to through cradle"
        )
        # The one of the segment is deleted by the segment, without the
        # labels: the PE then gets every frame through its other slot.
        self.ok("slot", "del", "310", "pe", "192.0.2.32", "esi", esi)
        self.assertIsNone(
            self.l2(f"PE 192.0.2.32 label 20320 and 89, of segment {esi}:")
        )
        self.assertRegex(
            self.l2("PE 192.0.2.32 label 20320:"),
            r": mpls-tunnel\d+, 0 addresses, a slot, flooded to$",
        )
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))
        self.assertIsNone(self.l2(f"segment {esi}:"))
        self.ok("slot", "del", "310", "pe", "192.0.2.32", "esi", esi)

        # The label this router gave for the segment: a frame which comes
        # with it comes in where one of a port of the segment would be
        # from. Without a port of the segment here there is no such place,
        # and the frame comes in where one without the label does.
        self.ok("es", "set", esi, "label", "77", "e1")
        fib = self.vapi.cli("show mpls fib 23100")
        self.assertRegex(
            fib, r"cradle-mpls-pop-l2: bridge domain index \d+, at loop\d+"
        )
        self.assertNotIn("under label 77", fib)

        # what is not a slot of a segment
        e = self.refused(
            3, "slot", "add", "310", "vtep", "192.0.2.32", "esi", esi, "esi-label", "88"
        )
        self.assertIn("a slot for an Ethernet segment is one to a PE", e)
        e = self.refused(
            3, "slot", "add", "310", "pe", "192.0.2.32", "label", "20320",
            "esi", esi, "esi-label", "3",
        )  # fmt: skip
        self.assertIn("label 3 of the segment: reserved, or not a label of 20 bits", e)
        e = self.refused(
            3,
            "slot",
            "add",
            "310",
            "pe",
            "192.0.2.32",
            "label",
            "20320",
            "esi-label",
            "88",
        )
        self.assertIn("esi_label is the label of a segment, and esi names none", e)
        self.refused(
            3, "slot", "add", "310", "pe", "192.0.2.32", "label", "20320",
            "esi", "00:11", "esi-label", "88",
        )  # fmt: skip

        self.ok("es", "del", esi)
        self.ok("slot", "del", "310", "pe", "192.0.2.32")
        self.ok("slot", "del", "310", "pe", "192.0.2.33")
        self.ok("ilm", "del", "23100")
        self.assertIsNone(self.l2("bridge domain 310:"))
        after = self.stats()
        self.assertEqual(after["l2_tunnels"], before["l2_tunnels"])
        self.assertEqual(after["l2_remotes"], before["l2_remotes"])
        self.assertEqual(after["es_segments"], before["es_segments"])
        self.assertEqual(after["bridge_domains"], before["bridge_domains"])
        self.assertEqual(after["l2_tunnel_errors"], before["l2_tunnel_errors"])

    def test_etree(self):
        """E-Tree: what a leaf sent goes to no leaf, here or on another router"""
        esi = "00:11:22:33:44:55:66:77:88:cc"
        before = self.stats()
        self.ok("nexthop", "241")
        self.ok("ilm", "add", "24100", "241", "pop-l2", "table", "410")
        self.ok("slot", "add", "410", "pe", "192.0.2.42", "label", "20420")
        self.ok("slot", "add", "410", "pe", "192.0.2.43", "label", "20430")
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))

        # A leaf port is named before it is there. linux-cp is not loaded
        # here, so it never is.
        self.ok("etree", "role", "e1", "leaf")
        self.assertIn(
            "leaf port e1: not a port of a bridge domain",
            self.vapi.cli("show cradle l2"),
        )
        self.ok("etree", "role", "e1", "leaf")
        self.assertEqual(self.stats()["etree_leaves"], before["etree_leaves"] + 1)

        # The label this router gave for its leaves: a frame which comes
        # with it under a label of a bridge domain comes in at an interface
        # of its own, which says that a leaf sent it.
        self.ok("etree", "leaf-label", "777")
        self.assertIn("label of the leaves 777", self.vapi.cli("show cradle l2"))
        fib = self.vapi.cli("show mpls fib 24100")
        rx = re.search(r"under label 777 at (cradle-relay\d+)", fib).group(1)
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"{rx}: to nothing, drops everything\n", relays)
        self.assertIn(f"{rx}: core leaf\n", relays)
        self.assertRegex(
            self.vapi.cli("show bridge-domain 410 detail"), rf"{rx} +\d+ +\d+ +1 +- +-"
        )
        self.ok("etree", "leaf-label", "778")
        fib = self.vapi.cli("show mpls fib 24100")
        self.assertNotIn("under label 777", fib)
        self.assertIn("under label 778 at cradle-relay", fib)

        # The slot of the leaves to a PE: a tunnel with the label the PE
        # gave for its leaves under the one of the bridge domain, and a
        # relay in the flood list which sends on what a leaf port sent. The
        # other slot of that PE gets the rest, and one of a segment too.
        self.ok(
            "slot",
            "add",
            "410",
            "pe",
            "192.0.2.42",
            "label",
            "20420",
            "leaf-label",
            "888",
        )
        self.ok(
            "slot", "add", "410", "pe", "192.0.2.42", "label", "20420",
            "esi", esi, "esi-label", "99",
        )  # fmt: skip
        leaves = self.l2("PE 192.0.2.42 label 20420 and 888, of the leaves:")
        plain = self.l2("PE 192.0.2.42 label 20420:")
        segment = self.l2(f"PE 192.0.2.42 label 20420 and 99, of segment {esi}:")
        index = re.search(r"index (\d+)", self.l2(f"segment {esi}:")).group(1)
        self.assertIn(
            "labels:[[20420 pipe ttl:255 exp:0][888 pipe ttl:255 exp:0]]",
            self.vapi.cli("show mpls tunnel"),
        )
        relays = self.vapi.cli("show cradle relays")
        for line, rule in (
            (leaves, "only-leaf"),
            (plain, f"not-leaf not-segment {index}"),
            (segment, f"not-leaf only-segment {index}"),
        ):
            self.assertRegex(line, r", a slot, flooded to through cradle-relay\d+$")
            tunnel = re.search(r"mpls-tunnel\d+", line).group(0)
            gate = re.search(r"cradle-relay\d+", line).group(0)
            self.assertIn(f"{gate}: to {tunnel}, {rule}\n", relays)
        self.assertRegex(
            self.l2("PE 192.0.2.43 label 20430:"), r", a slot, flooded to$"
        )

        # The leaves have one slot to a PE: other labels take the place of
        # the ones it had. It is deleted by a label of the leaves, any.
        stats = self.stats()
        self.ok(
            "slot",
            "add",
            "410",
            "pe",
            "192.0.2.42",
            "label",
            "20420",
            "leaf-label",
            "888",
        )
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])
        self.ok(
            "slot",
            "add",
            "410",
            "pe",
            "192.0.2.42",
            "label",
            "20420",
            "leaf-label",
            "889",
        )
        self.assertIsNone(self.l2("PE 192.0.2.42 label 20420 and 888, of the leaves:"))
        self.assertIsNotNone(
            self.l2("PE 192.0.2.42 label 20420 and 889, of the leaves:")
        )
        self.assertEqual(self.stats()["l2_tunnels"], stats["l2_tunnels"])
        self.ok("slot", "del", "410", "pe", "192.0.2.42", "esi", esi)
        self.assertRegex(
            self.l2("PE 192.0.2.42 label 20420:"), r"flooded to through cradle"
        )
        self.ok("slot", "del", "410", "pe", "192.0.2.42", "leaf-label", "1")
        self.assertIsNone(self.l2("PE 192.0.2.42 label 20420 and 889, of the leaves:"))
        self.assertRegex(
            self.l2("PE 192.0.2.42 label 20420:"), r", a slot, flooded to$"
        )
        self.ok("slot", "del", "410", "pe", "192.0.2.42", "leaf-label", "1")

        # A router which cannot be told what a leaf sent gets none of it:
        # the client names the slot.
        self.ok("etree", "root-only", "192.0.2.43", "20430", "on")
        self.assertIn(
            "192.0.2.43 label 20430 gets nothing of a leaf",
            self.vapi.cli("show cradle l2"),
        )
        line = self.l2("PE 192.0.2.43 label 20430:")
        gate = re.search(r"flooded to through (cradle-relay\d+)$", line).group(1)
        tunnel = re.search(r"mpls-tunnel\d+", line).group(0)
        self.assertIn(
            f"{gate}: to {tunnel}, not-leaf\n", self.vapi.cli("show cradle relays")
        )
        self.assertRegex(
            self.l2("PE 192.0.2.42 label 20420:"), r", a slot, flooded to$"
        )
        self.ok("etree", "root-only", "192.0.2.43", "20430", "off")
        self.assertRegex(
            self.l2("PE 192.0.2.43 label 20430:"), r", a slot, flooded to$"
        )

        # VXLAN: a VTEP which has leaves alone, which the client may name
        # before the tunnel is there. What comes from it is of a leaf, and
        # nothing of a leaf is flooded to it.
        self.ok("etree", "remote", "420", "192.0.2.44", "leaf-only")
        self.ok("vni", "set", "4200", "420")
        self.ok("vtep", "192.0.2.4")
        self.ok("slot", "add", "420", "vtep", "192.0.2.44")
        self.ok("slot", "add", "420", "vtep", "192.0.2.45")
        self.assertIn(
            "bridge domain 420: 192.0.2.44 has leaves alone",
            self.vapi.cli("show cradle l2"),
        )
        line = self.l2("VTEP 192.0.2.44:")
        gate = re.search(r"flooded to through (cradle-relay\d+)$", line).group(1)
        tunnel = re.search(r"vxlan_tunnel\d+", line).group(0)
        relays = self.vapi.cli("show cradle relays")
        self.assertIn(f"{gate}: to {tunnel}, not-leaf\n", relays)
        self.assertRegex(relays, rf"{tunnel}: core leaf peer \d+\n")
        bd = self.vapi.cli("show bridge-domain 420 detail")
        self.assertRegex(bd, rf"{gate} +\d+ +\d+ +1 +- +\*")
        self.assertRegex(bd, rf"{tunnel} +\d+ +\d+ +1 +- +-")
        other = re.search(r"vxlan_tunnel\d+", self.l2("VTEP 192.0.2.45:")).group(0)
        self.assertRegex(relays, rf"{other}: core peer \d+\n")
        self.assertRegex(self.l2("VTEP 192.0.2.45:"), r", a slot, flooded to$")

        # An address of a leaf of another router is in the L2 FIB at a
        # relay, which sends on to the tunnel what no leaf sent: one relay
        # for all the addresses behind a tunnel.
        macs = ["02:00:00:00:42:01", "02:00:00:00:42:02", "02:00:00:00:42:03"]
        self.ok("fdb", "add", macs[0], "420", "vtep", "192.0.2.44", "leaf")
        self.ok("fdb", "add", macs[1], "420", "vtep", "192.0.2.44", "leaf")
        self.ok("fdb", "add", macs[2], "420", "vtep", "192.0.2.45")
        show = self.vapi.cli("show cradle l2")
        filter_ = re.search(
            rf"{tunnel}: 2 addresses of leaves, at (cradle-relay\d+)", show
        ).group(1)
        self.assertNotEqual(filter_, gate)
        self.assertIn(
            f"{filter_}: to {tunnel}, not-leaf\n", self.vapi.cli("show cradle relays")
        )
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"{macs[0]} .* {filter_}")
        self.assertRegex(fib, rf"{macs[1]} .* {filter_}")
        self.assertRegex(fib, rf"{macs[2]} .* {other}")
        self.assertIn(
            f"{macs[0]} at VTEP 192.0.2.44, of a leaf", self.vapi.cli("show cradle fdb")
        )
        self.assertEqual(self.stats()["etree_filters"], before["etree_filters"] + 1)
        # set again as it is, VPP is not told; as of a root, it moves
        self.ok("fdb", "add", macs[0], "420", "vtep", "192.0.2.44", "leaf")
        self.ok("fdb", "add", macs[1], "420", "vtep", "192.0.2.44")
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"{macs[0]} .* {filter_}")
        self.assertRegex(fib, rf"{macs[1]} .* {tunnel}")
        self.ok("fdb", "add", macs[2], "420", "vtep", "192.0.2.45", "leaf")
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{macs[2]} .* cradle-relay")
        self.assertEqual(self.stats()["etree_filters"], before["etree_filters"] + 2)
        # the relay goes with the last address
        for mac in macs:
            self.ok("fdb", "del", mac, "420")
        self.assertEqual(self.stats()["etree_filters"], before["etree_filters"])
        self.assertNotIn("addresses of leaves", self.vapi.cli("show cradle l2"))

        # the VTEP has roots again
        self.ok("etree", "remote", "420", "192.0.2.44", "mixed")
        self.assertRegex(self.l2("VTEP 192.0.2.44:"), r", a slot, flooded to$")
        self.assertRegex(
            self.vapi.cli("show cradle relays"), rf"{tunnel}: core peer \d+\n"
        )

        # what is not said of leaves
        e = self.refused(3, "etree", "leaf-label", "3")
        self.assertIn("label 3 of the leaves: reserved, or not a label of 20 bits", e)
        e = self.refused(
            3,
            "slot",
            "add",
            "410",
            "pe",
            "192.0.2.42",
            "label",
            "20420",
            "leaf-label",
            "3",
        )
        self.assertIn("label 3 of the leaves: reserved, or not a label of 20 bits", e)
        e = self.refused(
            3, "slot", "add", "420", "vtep", "192.0.2.44", "leaf-label", "888"
        )
        self.assertIn(
            "a slot for the leaves of an E-Tree is one to a PE, with its label", e
        )
        e = self.refused(
            3, "slot", "add", "410", "pe", "192.0.2.42", "label", "20420",
            "esi", esi, "esi-label", "99", "leaf-label", "888",
        )  # fmt: skip
        self.assertIn("a slot is for a segment or for the leaves, not for both", e)
        self.refused(3, "etree", "remote", "0", "192.0.2.44", "leaf-only")
        self.refused(3, "etree", "remote", "420", "nowhere", "leaf-only")
        self.refused(3, "etree", "root-only", "nowhere", "20430", "on")

        self.ok("etree", "leaf-label", "0")
        self.assertNotIn("under label", self.vapi.cli("show mpls fib 24100"))
        self.ok("etree", "role", "e1", "root")
        self.ok("slot", "del", "420", "vtep", "192.0.2.44")
        self.ok("slot", "del", "420", "vtep", "192.0.2.45")
        self.ok("vni", "del", "4200")
        self.ok("slot", "del", "410", "pe", "192.0.2.42")
        self.ok("slot", "del", "410", "pe", "192.0.2.43")
        self.ok("ilm", "del", "24100")
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))
        self.assertIsNone(self.l2("bridge domain 410:"))
        self.assertIsNone(self.l2("bridge domain 420:"))
        after = self.stats()
        for name in (
            "l2_tunnels", "l2_remotes", "bridge_domains", "l2_tunnel_errors", "es_segments",
            "etree_leaves", "etree_leaf_only", "etree_root_only", "etree_filters",
        ):  # fmt: skip
            self.assertEqual(after[name], before[name], name)
        # the label and the bridge domain which were refused
        self.assertEqual(after["etree_errors"], before["etree_errors"] + 2)

    def test_xconnect_refused(self):
        """a cross-connect is checked before its port is looked for"""
        before = self.stats()
        relays = self.vapi.cli("show cradle relays")
        e = self.refused(3, "xc", "add", "e1", "sid", "192.0.2.1")
        self.assertIn("a SID is an IPv6 address", e)
        e = self.refused(3, "xc", "add", "e1", "sid", "::")
        self.assertIn(":: is not a SID", e)
        e = self.refused(3, "xc", "add", "e1", "sid", "2001:db8::1", "local", "ff02::1")
        self.assertIn("ff02::1 is not a SID", e)
        e = self.refused(3, "xc", "add", "e1", "vtep", "192.0.2.2", "vni", "0")
        self.assertIn("0 is not a VNI", e)
        e = self.refused(
            3, "xc", "add", "e1", "vtep", "192.0.2.2", "vni", "100", "local", "16777216"
        )
        self.assertIn("16777216 is not a VNI", e)
        e = self.refused(3, "xc", "add", "e1", "vtep", "0.0.0.0", "vni", "100")
        self.assertIn("0.0.0.0 is not the address of a VTEP", e)
        e = self.refused(3, "xc", "add", "e1", "pe", "192.0.2.2", "label", "3")
        self.assertIn("label 3: reserved, or not a label of 20 bits", e)
        e = self.refused(
            3,
            "xc",
            "add",
            "e1",
            "pe",
            "192.0.2.2",
            "label",
            "24000",
            "local",
            "1048576",
        )
        self.assertIn("label 1048576: reserved, or not a label of 20 bits", e)
        e = self.refused(3, "xc", "add", "e1", "pe", "224.0.0.1", "label", "24000")
        self.assertIn("224.0.0.1 is not the address of a PE", e)
        e = self.refused(
            3, "xc", "add", "e1", "vtep", "192.0.2.2", "vni", "100", "vid", "4095"
        )
        self.assertIn("4095 is not a VLAN", e)
        # a port is an interface linux-cp has a pair for: none here
        self.refused(
            9, "xc", "add", "e1", "vtep", "192.0.2.2", "vni", "100", "local", "101"
        )
        self.refused(
            9, "xc", "add", "e1", "pe", "192.0.2.2", "label", "24000", "local", "24001"
        )
        self.refused(
            9, "xc", "add", "e1", "pe", "192.0.2.2", "label", "24000", "vid", "30"
        )
        self.refused(9, "xc", "add", "e1", "sid", "2001:db8::1")
        self.refused(9, "xc", "add", "e1", "sid", "2001:db8::1", "local", "2001:db8::2")
        # and it has a name
        self.refused(3, "xc", "add", "", "vtep", "192.0.2.2", "vni", "100")
        # one which is not there is not an error
        self.ok("xc", "del", "e1")
        self.ok("xc", "del", "e1", "vid", "30")
        # nothing is left of a call which was refused
        after = self.stats()
        self.assertEqual(after["xconnects"], 0)
        self.assertEqual(after["xconnect_adds"], before["xconnect_adds"])
        self.assertEqual(after["xconnect_errors"], before["xconnect_errors"] + 15)
        self.assertEqual(
            after["xconnect_dels_absent"], before["xconnect_dels_absent"] + 2
        )
        self.assertEqual(after["l2_tunnels"], before["l2_tunnels"])
        self.assertEqual(after["labels"], before["labels"])
        self.assertEqual(after["sids"], before["sids"])
        self.assertEqual(self.vapi.cli("show cradle relays"), relays)
        self.assertNotIn("cross-connect", self.vapi.cli("show cradle l2"))

    def test_irb(self):
        """an L3 VNI is a routed interface in the table of its VRF, with a tunnel to each router"""
        me, far = "02:00:00:00:01:ff", "02:00:00:00:02:ff"
        before = self.stats()
        self.ok("vtep", "192.0.2.50")

        # The VNI: a bridge domain of the plugin's own, which learns and
        # floods nothing, with one routed interface which has the address of
        # this router and is in the table.
        self.ok("vni", "l3", "5000", "5010", me)
        line = self.l2("L3 VNI 5000:")
        self.assertRegex(
            line,
            rf"^L3 VNI 5000: loop\d+, bridge domain \d+ of VPP, table 5010, this router {me}$",
        )
        bvi = re.search(r"loop\d+", line).group(0)
        bd = re.search(r"bridge domain (\d+)", line).group(1)
        self.assertGreater(int(bd), 0xFFFF)
        self.assertRegex(self.vapi.cli("show mode"), rf"l2 bridge {bvi} bd_id {bd} bvi")
        self.assertRegex(self.vapi.cli("show hardware-interfaces " + bvi), me)
        stats = self.stats()
        self.assertEqual(stats["l3_vnis"], before["l3_vnis"] + 1)
        self.assertEqual(stats["bridge_domains"], before["bridge_domains"])

        # A nexthop into it: a tunnel of the VNI to the VTEP, the router
        # there behind it, and a neighbour of the routed interface. Routes of
        # both families go there, whatever the family of the VTEP.
        self.ok("nexthop", "231", "vtep", "192.0.2.52", "vni", "5000", "rmac", far)
        self.ok("route", "add", "10.231.0.0/24", "231", "table", "5010")
        self.ok("route", "add", "2001:db8:231::/64", "231", "table", "5010")
        line = self.l2("VTEP 192.0.2.52:")
        self.assertRegex(line, rf": vxlan_tunnel\d+, the router {far}, 1 nexthops$")
        tunnel = re.search(r"vxlan_tunnel\d+", line).group(0)
        self.assertRegex(
            self.vapi.cli("show vxlan tunnel"),
            r"src 192.0.2.50 dst 192.0.2.52 src_port 4789 dst_port 4789 vni 5000",
        )
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{far} .* {tunnel}")
        self.assertRegex(
            self.vapi.cli("show ip neighbor"), rf"192.0.2.52 +S\S* +{far} +{bvi}"
        )
        fib = self.vapi.cli("show ip fib table 5010 10.231.0.0/24")
        self.assertIn(f"ipv4 via 192.0.2.52 {bvi}", fib)
        self.assertIn("0200000002ff0200000001ff0800", fib)
        fib = self.vapi.cli("show ip6 fib table 5010 2001:db8:231::/64")
        self.assertIn("0200000002ff0200000001ff86dd", fib)
        # the neighbour is no route to the VTEP in the table of the customer
        self.assertNotIn("192.0.2.52/32", self.vapi.cli("show ip fib table 5010"))
        self.assertIn(
            f"L3 VNI 5000 to the router {far} at VTEP 192.0.2.52, 2 routes",
            self.vapi.cli("show cradle nexthops"),
        )
        stats = self.stats()
        self.assertEqual(stats["l3_vni_remotes"], before["l3_vni_remotes"] + 1)
        self.assertEqual(stats["l2_tunnels"], before["l2_tunnels"] + 1)

        # another nexthop to the same router: the same tunnel
        self.ok(
            "nexthop",
            "232",
            "via",
            "10.255.0.32",
            "vtep",
            "192.0.2.52",
            "vni",
            "5000",
            "rmac",
            far,
        )
        self.assertRegex(self.l2("VTEP 192.0.2.52:"), r", 2 nexthops$")
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])

        # A nexthop into a VNI which is not set, as BGP may have a route
        # before the device of the VNI is there: what is needed is made, and
        # the routed interface is down until the VNI is set.
        self.ok(
            "nexthop",
            "233",
            "vtep",
            "192.0.2.53",
            "vni",
            "5001",
            "rmac",
            "02:00:00:00:03:ff",
        )
        self.ok("route", "add", "10.233.0.0/24", "233", "table", "5011")
        self.assertRegex(self.l2("L3 VNI 5001:"), r"bridge domain \d+ of VPP, not set$")
        self.assertIn("dpo-drop", self.vapi.cli("show ip fib table 5011 10.233.0.0/24"))
        self.ok("vni", "l3", "5001", "5011", "02:00:00:00:01:fe")
        self.assertIn(
            "0200000003ff0200000001fe0800",
            self.vapi.cli("show ip fib table 5011 10.233.0.0/24"),
        )
        self.assertEqual(self.stats()["l3_vnis"], before["l3_vnis"] + 2)

        # the address of this router, and the table, are changed in place
        stats = self.stats()
        self.ok("vni", "l3", "5000", "5012", "02:00:00:00:01:aa")
        self.assertRegex(
            self.l2("L3 VNI 5000:"),
            rf"{bvi}, .*, table 5012, this router 02:00:00:00:01:aa$",
        )
        self.assertIn(
            "0200000002ff0200000001aa0800",
            self.vapi.cli("show ip fib table 5010 10.231.0.0/24"),
        )
        # and so is the address of the router at the other VTEP
        self.ok(
            "nexthop",
            "231",
            "vtep",
            "192.0.2.52",
            "vni",
            "5000",
            "rmac",
            "02:00:00:00:02:aa",
        )
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"02:00:00:00:02:aa .* {tunnel}")
        self.assertNotIn(far, fib)
        self.assertIn(
            "0200000002aa0200000001aa0800",
            self.vapi.cli("show ip fib table 5010 10.231.0.0/24"),
        )
        self.assertEqual(self.stats()["l2_tunnel_adds"], stats["l2_tunnel_adds"])

        # what is refused, and said
        e = self.refused(
            3, "nexthop", "234", "vtep", "192.0.2.54", "vni", "0", "rmac", far
        )
        self.assertIn("0 is not a VNI", e)
        e = self.refused(
            3,
            "nexthop",
            "234",
            "vtep",
            "192.0.2.54",
            "vni",
            "5000",
            "rmac",
            "01:00:5e:00:00:01",
        )
        self.assertIn("is not the address of the router at the VTEP", e)
        e = self.refused(
            3,
            "nexthop",
            "234",
            "vtep",
            "192.0.2.54",
            "vni",
            "5000",
            "rmac",
            far,
            "label",
            "16",
        )
        self.assertIn("a VXLAN tunnel, and labels, segments or another tunnel", e)
        e = self.refused(3, "vni", "l3", "5002", "5010", "00:00:00:00:00:00")
        self.assertIn("an L3 VNI needs the address of this router", e)
        e = self.refused(3, "ilm", "add", "23100", "231", "swap")
        self.assertIn("nexthop 231 routes into an L3 VNI", e)
        self.assertIsNone(self.l2("L3 VNI 5002:"))
        self.assertIsNone(self.l2("VTEP 192.0.2.54:"))

        # A VNI is that of a bridge domain or that of a table. As that of a
        # bridge domain it routes no more, and the nexthops keep what was made.
        self.ok("vni", "set", "5000", "150")
        self.assertIn("VNI 5000", self.l2("bridge domain 150:"))
        self.assertRegex(self.l2("L3 VNI 5000:"), r", not set$")
        self.assertIn("dpo-drop", self.vapi.cli("show ip fib table 5010 10.231.0.0/24"))
        self.ok("vni", "l3", "5000", "5010", me)
        self.assertNotIn("VNI 5000", self.l2("bridge domain 150:") or "")
        self.assertRegex(self.l2("L3 VNI 5000:"), rf", table 5010, this router {me}$")
        self.assertIn(
            "0200000002aa0200000001ff0800",
            self.vapi.cli("show ip fib table 5010 10.231.0.0/24"),
        )

        # another address of this VTEP: the tunnels are made again
        self.ok("vtep", "192.0.2.59")
        tunnels = self.vapi.cli("show vxlan tunnel")
        self.assertIn("src 192.0.2.59 dst 192.0.2.52", tunnels)
        self.assertIn("src 192.0.2.59 dst 192.0.2.53", tunnels)
        self.assertNotIn("src 192.0.2.50 ", tunnels)
        self.assertRegex(
            self.vapi.cli("show l2fib all"), r"02:00:00:00:02:aa .* vxlan_tunnel"
        )

        # The VNI which is deleted is set no more, and goes with the last
        # nexthop into it: here, as they become nexthops of another kind.
        self.ok("vni", "del", "5001")
        self.assertRegex(self.l2("L3 VNI 5001:"), r", not set$")
        self.ok("route", "del", "10.233.0.0/24", "table", "5011")
        self.ok("nexthop", "233", "via", "10.255.0.33")
        self.assertIsNone(self.l2("L3 VNI 5001:"))
        self.assertNotIn("dst 192.0.2.53", self.vapi.cli("show vxlan tunnel"))

        self.ok("route", "del", "10.231.0.0/24", "table", "5010")
        self.ok("route", "del", "2001:db8:231::/64", "table", "5010")
        self.ok("nexthop", "231", "via", "10.255.0.31")
        self.assertRegex(self.l2("VTEP 192.0.2.52:"), r", 1 nexthops$")
        self.ok("nexthop", "232", "via", "10.255.0.32")
        self.assertIsNone(self.l2("VTEP 192.0.2.52:"))
        self.assertIsNotNone(self.l2("L3 VNI 5000:"))
        self.ok("vni", "del", "5000")
        self.assertIsNone(self.l2("L3 VNI 5000:"))
        # a VNI which is not there is not an error
        self.ok("vni", "del", "5000")

        self.assertNotIn("vni 500", self.vapi.cli("show vxlan tunnel"))
        self.assertNotIn(bvi, self.vapi.cli("show interface"))
        self.assertNotIn(bd, self.vapi.cli("show bridge-domain"))
        after = self.stats()
        for k in "l3_vnis", "l3_vni_remotes", "l2_tunnels", "l2_tunnel_errors":
            self.assertEqual(after[k], before[k], k)
        self.assertEqual(
            after["l2_tunnel_adds"] - before["l2_tunnel_adds"],
            after["l2_tunnel_dels"] - before["l2_tunnel_dels"],
        )

    def test_bridge_watch(self):
        """WatchFdb waits for what is learned, and ends when its client leaves"""
        before = self.stats()
        # nothing is learned without a port: the client waits, then leaves
        self.assertIn("events 0", self.ok("watch", "0", "1"))
        for _ in range(50):
            after = self.stats()
            if after["fdb_watchers"] == before["fdb_watchers"]:
                break
            self.sleep(0.1)
        self.assertEqual(after["fdb_watchers"], before["fdb_watchers"])
        self.assertEqual(after["fdb_watches"], before["fdb_watches"] + 1)
        self.assertEqual(after["fdb_watch_overruns"], before["fdb_watch_overruns"])
        # the calls behind it in the queue were executed meanwhile, and are
        self.ok("nexthop", "171", "via", "10.255.0.71")

    def test_capabilities(self):
        """the plugin says what it is and what it can do"""
        caps = self.ok("capabilities").splitlines()
        self.assertIn("engine vpp", caps)
        self.assertIn("feature resync", caps)
        # the instance is the one a probe reads, and stays
        instance = [l for l in caps if l.startswith("instance ")]
        self.assertEqual(instance, [f"instance {self.stats()['engine_start_time']}"])
        self.assertEqual(self.ok("capabilities").splitlines(), caps)

    def test_x_bridge_mpls_resync(self):
        """a resync keeps the label and the PEs which are sent again, and no others"""
        a, b = 5041, 5042
        mac = "02:00:00:00:21:01"
        self.ok("nexthop", "211", instance=a)
        self.ok("ilm", "add", "21100", "211", "pop-l2", "table", "210", instance=a)
        self.ok("ilm", "add", "21101", "211", "pop-l2", "table", "210", instance=a)
        self.ok(
            "fdb", "add", mac, "210", "pe", "192.0.2.211", "label", "21200", instance=a
        )
        self.ok("slot", "add", "210", "pe", "192.0.2.211", "label", "21200", instance=a)
        self.ok("slot", "add", "210", "pe", "192.0.2.212", "label", "21200", instance=a)
        before = self.stats()
        self.assertEqual(before["l2_tunnels"], 2)
        line = self.l2("bridge domain 210:")
        self.assertRegex(line, r", 2 labels at loop\d+$")
        rx = re.search(r"loop\d+", line).group(0)

        self.ok("resync", "begin", instance=b)
        self.ok("nexthop", "212", instance=b)
        self.ok("ilm", "add", "21100", "212", "pop-l2", "table", "210", instance=b)
        self.ok(
            "fdb", "add", mac, "210", "pe", "192.0.2.211", "label", "21200", instance=b
        )
        self.assertEqual(self.stats()["l2_tunnels"], 2)

        # the label which was not sent again counts as a route
        out = self.ok("resync", "end", instance=b)
        self.assertIn("removed 1 routes, 1 nexthops, 0 ports", out)
        after = self.stats()
        self.assertEqual(after["l2_tunnels"], 1)
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertEqual(after["l2_tunnel_dels"], before["l2_tunnel_dels"] + 1)
        self.assertRegex(self.l2("bridge domain 210:"), rf", 1 labels at {rx}$")
        self.assertRegex(
            self.l2("PE 192.0.2.211 label 21200:"), r": mpls-tunnel\d+, 1 addresses$"
        )
        self.assertIsNone(self.l2("PE 192.0.2.212"))
        self.assertIn(f"{rx}-rx-dpo: ethernet", self.vapi.cli("show mpls fib 21100"))
        # left for the next client, which begins no resync: it goes then

    def test_x_bridge_resync(self):
        """a resync keeps the tunnels of what is sent again, and no others"""
        # Named so that it runs before the resync of everything else, which
        # counts what it removes.
        a, b = 5051, 5052
        self.ok("vni", "set", "140", "140", instance=a)
        # a client which begins no resync: what the last one had is gone
        self.assertIsNone(self.l2("bridge domain 210:"))
        self.assertIn("No MPLS tunnels", self.vapi.cli("show mpls tunnel"))
        self.assertNotIn("loop", self.vapi.cli("show interface"))
        self.ok("vtep", "192.0.2.140", instance=a)
        self.ok(
            "fdb", "add", "02:00:00:00:14:01", "140", "vtep", "192.0.2.141", instance=a
        )
        self.ok(
            "fdb", "add", "02:00:00:00:14:02", "140", "vtep", "192.0.2.142", instance=a
        )
        self.ok("slot", "add", "140", "vtep", "192.0.2.141", instance=a)
        self.ok("slot", "add", "140", "vtep", "192.0.2.143", instance=a)
        before = self.stats()
        self.assertEqual(before["l2_tunnels"], 3)

        # everything stays while the next client says what it has
        self.ok("resync", "begin", instance=b)
        self.ok("vni", "set", "140", "140", instance=b)
        self.ok("vtep", "192.0.2.140", instance=b)
        self.ok(
            "fdb", "add", "02:00:00:00:14:01", "140", "vtep", "192.0.2.141", instance=b
        )
        open_ = self.stats()
        self.assertEqual(open_["l2_tunnels"], 3)
        self.assertEqual(open_["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertRegex(
            self.l2("VTEP 192.0.2.141:"), r"1 addresses, a slot, flooded to$"
        )

        # The end. An address which was not sent again counts as a route.
        # Its VTEP goes with it, and so does the one which was only flooded
        # to; the one of the address which stays is flooded to no more.
        out = self.ok("resync", "end", instance=b)
        self.assertIn("removed 1 routes, 0 nexthops, 0 ports", out)
        after = self.stats()
        self.assertEqual(after["l2_tunnels"], 1)
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertEqual(after["l2_tunnel_dels"], before["l2_tunnel_dels"] + 2)
        self.assertRegex(
            self.l2("VTEP 192.0.2.141:"), r": vxlan_tunnel\d+, 1 addresses$"
        )
        self.assertIsNone(self.l2("VTEP 192.0.2.142:"))
        self.assertIsNone(self.l2("VTEP 192.0.2.143:"))
        self.assertNotIn("02:00:00:00:14:02", self.vapi.cli("show l2fib all"))

        # A resync which says neither the VNI nor the address of this VTEP
        # again: the address behind the other VTEP is kept, without a tunnel.
        self.ok("resync", "begin", instance=a)
        self.ok(
            "fdb", "add", "02:00:00:00:14:01", "140", "vtep", "192.0.2.141", instance=a
        )
        self.assertIn("removed 0 routes", self.ok("resync", "end", instance=a))
        self.assertNotIn("VTEP source", self.vapi.cli("show cradle l2"))
        self.assertNotIn("VNI 140", self.l2("bridge domain 140:"))
        self.assertEqual(
            self.l2("VTEP 192.0.2.141:"), "VTEP 192.0.2.141: no tunnel, 1 addresses"
        )
        self.assertEqual(self.stats()["l2_tunnels"], 0)
        self.assertNotIn("02:00:00:00:14:01", self.vapi.cli("show l2fib all"))
        # and has one again when both are said
        self.ok("vni", "set", "140", "140", instance=a)
        self.ok("vtep", "192.0.2.140", instance=a)
        self.assertRegex(
            self.vapi.cli("show l2fib all"), r"02:00:00:00:14:01 .* vxlan_tunnel"
        )
        self.assertEqual(self.stats()["l2_tunnels"], 1)
        # left for the next client, which begins no resync: it goes then

    def test_x_etree_resync(self):
        """a resync keeps what was said of leaves again"""
        a, b = 5081, 5082
        mac = "02:00:00:00:18:01"
        self.ok("nexthop", "181", instance=a)
        self.ok("ilm", "add", "18100", "181", "pop-l2", "table", "180", instance=a)
        self.ok("etree", "role", "e1", "leaf", instance=a)
        self.ok("etree", "role", "e2", "leaf", instance=a)
        self.ok("etree", "leaf-label", "777", instance=a)
        self.ok("slot", "add", "180", "pe", "192.0.2.181", "label", "20181", instance=a)
        self.ok(
            "slot", "add", "180", "pe", "192.0.2.181", "label", "20181", "leaf-label", "888",
            instance=a,
        )  # fmt: skip
        self.ok("slot", "add", "180", "pe", "192.0.2.182", "label", "20182", instance=a)
        self.ok("etree", "root-only", "192.0.2.182", "20182", "on", instance=a)
        self.ok("vni", "set", "1810", "181", instance=a)
        self.ok("vtep", "192.0.2.180", instance=a)
        self.ok("slot", "add", "181", "vtep", "192.0.2.183", instance=a)
        self.ok("slot", "add", "181", "vtep", "192.0.2.184", instance=a)
        self.ok("etree", "remote", "181", "192.0.2.183", "leaf-only", instance=a)
        self.ok("etree", "remote", "181", "192.0.2.184", "leaf-only", instance=a)
        self.ok("fdb", "add", mac, "181", "vtep", "192.0.2.183", "leaf", instance=a)
        before = self.stats()
        self.assertEqual(before["etree_leaves"], 2)
        self.assertEqual(before["etree_leaf_only"], 2)
        self.assertEqual(before["etree_root_only"], 1)
        self.assertEqual(before["etree_filters"], 1)
        relays = self.vapi.cli("show cradle relays")

        # everything stays while the next client says what it has
        self.ok("resync", "begin", instance=b)
        self.ok("nexthop", "181", instance=b)
        self.ok("ilm", "add", "18100", "181", "pop-l2", "table", "180", instance=b)
        self.ok("etree", "role", "e1", "leaf", instance=b)
        self.ok("etree", "leaf-label", "777", instance=b)
        self.ok("slot", "add", "180", "pe", "192.0.2.181", "label", "20181", instance=b)
        self.ok("slot", "add", "180", "pe", "192.0.2.182", "label", "20182", instance=b)
        self.ok("vni", "set", "1810", "181", instance=b)
        self.ok("vtep", "192.0.2.180", instance=b)
        self.ok("slot", "add", "181", "vtep", "192.0.2.183", instance=b)
        self.ok("slot", "add", "181", "vtep", "192.0.2.184", instance=b)
        self.ok("etree", "remote", "181", "192.0.2.183", "leaf-only", instance=b)
        self.ok("fdb", "add", mac, "181", "vtep", "192.0.2.183", "leaf", instance=b)
        self.assertEqual(self.vapi.cli("show cradle relays"), relays)
        self.assertEqual(self.stats()["l2_tunnel_adds"], before["l2_tunnel_adds"])

        # The end: what was not said again of leaves is no longer so. The
        # slot of the leaves is gone, and the other one of that PE gets
        # every frame.
        self.ok("resync", "end", instance=b)
        after = self.stats()
        self.assertEqual(after["etree_leaves"], 1)
        self.assertEqual(after["etree_leaf_only"], 1)
        self.assertEqual(after["etree_root_only"], 0)
        self.assertEqual(after["etree_filters"], 1)
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"])
        show = self.vapi.cli("show cradle l2")
        self.assertIn("leaf port e1:", show)
        self.assertNotIn("leaf port e2:", show)
        self.assertIn("label of the leaves 777", show)
        self.assertIsNone(self.l2("PE 192.0.2.181 label 20181 and 888, of the leaves:"))
        self.assertRegex(
            self.l2("PE 192.0.2.181 label 20181:"), r", a slot, flooded to$"
        )
        self.assertRegex(
            self.l2("PE 192.0.2.182 label 20182:"), r", a slot, flooded to$"
        )
        self.assertRegex(
            self.l2("VTEP 192.0.2.183:"), r"flooded to through cradle-relay\d+$"
        )
        self.assertRegex(self.l2("VTEP 192.0.2.184:"), r", a slot, flooded to$")
        self.assertIn(
            "under label 777 at cradle-relay", self.vapi.cli("show mpls fib 18100")
        )
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* cradle-relay")
        # the relay of the label, the gate of a VTEP and the filter
        self.assertIn("relays: 3,", self.vapi.cli("show cradle relays"))

        # A client which is another and begins no resync: nothing of the
        # leaves is left.
        self.ok("etree", "leaf-label", "0", instance=5083)
        after = self.stats()
        for name in ("etree_leaves", "etree_leaf_only", "etree_filters", "l2_tunnels"):
            self.assertEqual(after[name], 0, name)
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))

    def test_x_irb_resync(self):
        """a resync keeps the tunnel of an L3 VNI while its nexthops are said again"""
        a, b = 5061, 5062
        me, far = "02:00:00:00:16:ff", "02:00:00:00:16:01"
        self.ok("vtep", "192.0.2.160", instance=a)
        self.ok("vni", "l3", "5160", "5161", me, instance=a)
        self.ok(
            "nexthop",
            "191",
            "vtep",
            "192.0.2.161",
            "vni",
            "5160",
            "rmac",
            far,
            instance=a,
        )
        self.ok(
            "nexthop", "192", "vtep", "192.0.2.162", "vni", "5160", "rmac",
            "02:00:00:00:16:02", instance=a,
        )  # fmt: skip
        self.ok("route", "add", "10.191.0.0/24", "191", "table", "5161", instance=a)
        self.ok("route", "add", "10.192.0.0/24", "192", "table", "5161", instance=a)
        before = self.stats()
        self.assertEqual(before["l3_vnis"], 1)
        self.assertEqual(before["l3_vni_remotes"], 2)
        self.assertEqual(before["l2_tunnels"], 2)

        # The next client gives the id of the nexthop to another before it
        # says the one which routes into the VNI: the tunnel stays meanwhile,
        # and the packets of the other side are taken out of it.
        self.ok("resync", "begin", instance=b)
        self.ok("nexthop", "191", "via", "10.255.0.91", instance=b)
        self.assertRegex(
            self.l2("VTEP 192.0.2.161:"), r": vxlan_tunnel\d+, .*, 0 nexthops$"
        )
        self.ok("vtep", "192.0.2.160", instance=b)
        self.ok("vni", "l3", "5160", "5161", me, instance=b)
        self.ok(
            "nexthop",
            "193",
            "vtep",
            "192.0.2.161",
            "vni",
            "5160",
            "rmac",
            far,
            instance=b,
        )
        self.ok("route", "add", "10.191.0.0/24", "193", "table", "5161", instance=b)
        self.assertRegex(
            self.l2("VTEP 192.0.2.161:"), r": vxlan_tunnel\d+, .*, 1 nexthops$"
        )
        open_ = self.stats()
        self.assertEqual(open_["l2_tunnels"], 2)
        self.assertEqual(open_["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertEqual(open_["l2_tunnel_dels"], before["l2_tunnel_dels"])

        # the end: the router no route goes to any more leaves, with its tunnel
        out = self.ok("resync", "end", instance=b)
        self.assertIn("removed 1 routes, 1 nexthops, 0 ports", out)
        after = self.stats()
        self.assertEqual(after["l3_vnis"], 1)
        self.assertEqual(after["l3_vni_remotes"], 1)
        self.assertEqual(after["l2_tunnels"], 1)
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertIsNone(self.l2("VTEP 192.0.2.162:"))
        self.assertIn(
            "0200000016010200000016ff0800",
            self.vapi.cli("show ip fib table 5161 10.191.0.0/24"),
        )

        # A resync which does not say the VNI again: it is set no more, the
        # route into it stays and drops.
        self.ok("resync", "begin", instance=a)
        self.ok("vtep", "192.0.2.160", instance=a)
        self.ok(
            "nexthop",
            "193",
            "vtep",
            "192.0.2.161",
            "vni",
            "5160",
            "rmac",
            far,
            instance=a,
        )
        self.ok("route", "add", "10.191.0.0/24", "193", "table", "5161", instance=a)
        # (the nexthop which took the id of another is not said again either)
        out = self.ok("resync", "end", instance=a)
        self.assertIn("removed 0 routes, 1 nexthops, 0 ports", out)
        self.assertRegex(self.l2("L3 VNI 5160:"), r", not set$")
        self.assertIn("dpo-drop", self.vapi.cli("show ip fib table 5161 10.191.0.0/24"))
        self.assertEqual(self.stats()["l3_vni_remotes"], 1)
        # left for the next client, which begins no resync: it goes then

    def test_x_es_resync(self):
        """a resync keeps the segments and their routers which are said again"""
        a, b = 5071, 5072
        one, two = "00:11:22:33:44:55:66:77:88:01", "00:11:22:33:44:55:66:77:88:02"
        mac = "02:00:00:00:17:01"
        self.ok("vni", "set", "170", "170", instance=a)
        self.ok("vtep", "192.0.2.170", instance=a)
        self.ok("es", "set", one, "e1", instance=a)
        self.ok("es", "role", one, "170", "non-df", instance=a)
        self.ok("es", "role", one, "171", "non-df", instance=a)
        self.ok("es", "peers", one, "192.0.2.171", instance=a)
        self.ok("es", "set", two, "e2", instance=a)
        self.ok("es", "nhg", one, "170", "vtep", "192.0.2.171", instance=a)
        self.ok("es", "nhg", two, "170", "vtep", "192.0.2.172", instance=a)
        self.ok("slot", "add", "170", "pe", "192.0.2.173", "label", "20173", instance=a)
        self.ok(
            "slot", "add", "170", "pe", "192.0.2.173", "label", "20173",
            "esi", one, "esi-label", "88", instance=a,
        )  # fmt: skip
        self.ok("fdb", "add", mac, "170", "esi", one, instance=a)
        self.ok("fdb", "add", "02:00:00:00:17:02", "170", "esi", two, instance=a)
        before = self.stats()
        self.assertEqual(before["es_segments"], 2)
        self.assertEqual(before["es_groups"], 2)
        self.assertEqual(before["l2_tunnels"], 4)
        self.assertRegex(
            self.l2("PE 192.0.2.173 label 20173:"), r"flooded to through cradle"
        )

        # everything stays while the next client says what it has
        self.ok("resync", "begin", instance=b)
        self.ok("vni", "set", "170", "170", instance=b)
        self.ok("vtep", "192.0.2.170", instance=b)
        self.ok("es", "set", one, "e1", instance=b)
        self.ok("es", "role", one, "170", "non-df", instance=b)
        self.ok("es", "nhg", one, "170", "vtep", "192.0.2.171", instance=b)
        self.ok("slot", "add", "170", "pe", "192.0.2.173", "label", "20173", instance=b)
        self.ok("fdb", "add", mac, "170", "esi", one, instance=b)
        open_ = self.stats()
        self.assertEqual(open_["es_segments"], 2)
        self.assertEqual(open_["l2_tunnels"], 4)
        self.assertEqual(open_["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertRegex(
            self.vapi.cli("show l2fib all"), r"02:00:00:00:17:02 .* cradle-relay"
        )

        # The end: the segment which was not said again is gone, with its
        # routers and the address behind it. Of the other, what was not
        # said again: the routers of it and one bridge domain where this
        # router is not the forwarder.
        out = self.ok("resync", "end", instance=b)
        self.assertIn("removed 1 routes, 0 nexthops, 0 ports", out)
        after = self.stats()
        self.assertEqual(after["es_segments"], 1)
        self.assertEqual(after["es_groups"], 1)
        # the slot of the segment was not said again: the one of the PE
        # which was gets every frame
        self.assertEqual(after["l2_tunnels"], 2)
        self.assertRegex(
            self.l2("PE 192.0.2.173 label 20173:"), r", a slot, flooded to$"
        )
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertIsNone(self.l2(f"segment {two}:"))
        self.assertRegex(self.l2(f"segment {one}:"), r": index \d+, ports e1$")
        show = self.vapi.cli("show cradle l2")
        self.assertIn("bridge domain 170: not the designated forwarder", show)
        self.assertNotIn("bridge domain 171: not the designated forwarder", show)
        fib = self.vapi.cli("show l2fib all")
        self.assertRegex(fib, rf"{mac} .* cradle-relay")
        self.assertNotIn("02:00:00:00:17:02", fib)
        self.assertIn("relays: 1,", self.vapi.cli("show cradle relays"))
        # left for the next client, which begins no resync: it goes then

    def test_x_srv6_resync(self):
        """a resync keeps the SIDs of a bridge domain and the relays to the SIDs said again"""
        a, b = 5091, 5092
        bd, mac = "190", "02:00:00:00:19:01"
        dt2m = (
            "sid",
            "add",
            "fc00:19:0:101::/64",
            "End.DT2M",
            "table",
            bd,
            "arg",
            "16",
        )
        self.ok("sid", "add", "fc00:19:0:100::", "End.DT2U", "table", bd, instance=a)
        self.ok(*dt2m, instance=a)
        self.ok("etree", "leaf-arg", "7", instance=a)
        self.ok("slot", "add", bd, "sid", "fc00:19:2:101::", instance=a)
        self.ok(
            "slot", "add", bd, "sid", "fc00:19:2:101::", "leaf-sid", "fc00:19:2:101:9::",
            instance=a,
        )  # fmt: skip
        self.ok("slot", "add", bd, "sid", "fc00:19:3:101::", instance=a)
        self.ok("fdb", "add", mac, bd, "sid", "fc00:19:2:100::", instance=a)
        before = self.stats()
        self.assertEqual(before["sids"], 2)
        self.assertEqual(before["l2_tunnels"], 4)
        relays = self.vapi.cli("show cradle relays")
        sids = self.vapi.cli("show sr localsids")

        # everything stays while the next client says what it has
        self.ok("resync", "begin", instance=b)
        self.ok(*dt2m, instance=b)
        self.ok("etree", "leaf-arg", "7", instance=b)
        self.ok("slot", "add", bd, "sid", "fc00:19:2:101::", instance=b)
        self.ok("fdb", "add", mac, bd, "sid", "fc00:19:2:100::", instance=b)
        self.assertEqual(self.vapi.cli("show cradle relays"), relays)
        self.assertEqual(self.vapi.cli("show sr localsids"), sids)
        self.assertEqual(self.stats()["l2_tunnel_adds"], before["l2_tunnel_adds"])

        # The end: the SID and the slots which were not said again are gone.
        # The slot which was said again gets every frame, that of the leaves
        # being gone, and nothing was made anew.
        self.ok("resync", "end", instance=b)
        after = self.stats()
        self.assertEqual(after["sids"], 1)
        self.assertEqual(after["l2_tunnels"], 2)
        self.assertEqual(after["l2_tunnel_adds"], before["l2_tunnel_adds"])
        self.assertRegex(self.l2(f"bridge domain {bd}:"), r"1 SIDs at cradle-relay\d+$")
        self.assertNotIn("fc00:19:0:100::", self.vapi.cli("show sr localsids"))
        self.assertIn("fc00:19:0:101::/64", self.vapi.cli("show sr localsids"))
        self.assertIsNone(self.l2("SID fc00:19:2:101::, of the leaves:"))
        self.assertIsNone(self.l2("SID fc00:19:3:101:::"))
        self.assertRegex(self.l2("SID fc00:19:2:101:::"), r", a slot, flooded to$")
        self.assertRegex(
            self.l2("SID fc00:19:2:100:::"), r": cradle-relay\d+, 1 addresses$"
        )
        self.assertRegex(self.vapi.cli("show l2fib all"), rf"{mac} .* cradle-relay")
        self.assertIn("argument of the leaves 7", self.vapi.cli("show cradle l2"))
        # where the SIDs come in, and the two which are sent to
        self.assertIn("relays: 3,", self.vapi.cli("show cradle relays"))

        # A client which is another and begins no resync: nothing is left.
        self.ok("etree", "leaf-arg", "0", instance=5093)
        after = self.stats()
        for name in ("sids", "bridge_domains", "l2_remotes", "l2_tunnels", "fdb"):
            self.assertEqual(after[name], 0, name)
        self.assertIn("relays: 0,", self.vapi.cli("show cradle relays"))
        self.assertNotIn("fc00:19:", self.vapi.cli("show sr localsids"))

    def test_y_resync(self):
        """a client keeps what the last one left, and ends with what it sent"""
        # Named so that it runs after the tests without a name, and before
        # the one which removes everything.
        self.ok("nexthop", "151", "via", "10.255.0.51", instance=5151)
        # a client which begins no resync: the bridge domain of the last goes
        self.assertEqual(self.stats()["bridge_domains"], 0)
        self.assertEqual(self.stats()["l2_tunnels"], 0)
        self.assertNotIn("vni 140", self.vapi.cli("show vxlan tunnel"))
        self.assertNotIn("VTEP source", self.vapi.cli("show cradle l2"))
        # and so does the L3 VNI, with what was made for it
        self.assertEqual(self.stats()["l3_vni_remotes"], 0)
        self.assertIsNone(self.l2("L3 VNI"))
        self.assertNotIn("loop", self.vapi.cli("show interface"))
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
