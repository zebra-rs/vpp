/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* A client of the cradle plugin, for its tests. It is not part of VPP. */

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include <grpcpp/grpcpp.h>

#include "cradle.grpc.pb.h"

using cradle::v1::Cradle;
using Clock = std::chrono::steady_clock;

static int
usage ()
{
  fprintf (
    stderr,
    "usage: cradle_test_client [--instance <n>] <socket> <command>\n"
    "\n"
    "--instance <n>  names the client, as a control plane does: a call with\n"
    "                another number than the one before starts a new session\n"
    "\n"
    "stats                                    GetStats\n"
    "summary                                  GetFibSummary\n"
    "capabilities                             GetCapabilities\n"
    "resync begin | resync end                what is there is stale, what is still stale goes\n"
    "unimplemented                            expects UNIMPLEMENTED from an RPC VPP does not have\n"
    "bench <calls> <threads>                  GetStats <calls> times from <threads> threads\n"
    "port set <name> <table> | port del <name>\n"
    "port bridge <name> <bd>                  the port is one of the bridge domain\n"
    "domain <bd> [<port>]...                  SetL2Domain, without ports it is deleted\n"
    "vni set <vni> <bd> | vni del <vni>       the VNI of a bridge domain\n"
    "vni l3 <vni> <table> <mac>               an L3 VNI\n"
    "vtep <address>                           SetVtepSource\n"
    "fdb add <mac> <bd> vtep|pe|sid <address> [label <n>] [esi <esi>] [leaf] [nexthop <id>]\n"
    "fdb add <mac> <bd> esi <esi>             behind the routers of an Ethernet segment\n"
    "fdb local <mac> <bd> <port>\n"
    "fdb del <mac> <bd>\n"
    "fdb flush [port <name>] [bd <bd>]        what was learned is forgotten\n"
    "slot add|del <bd> vtep|pe|sid <address> [label <n>] [esi <esi> [esi-label <n>]]\n"
    "         [leaf-label <n>] [leaf-sid <sid>] for a segment, or for the leaves of an E-Tree\n"
    "es set <esi> [label <n>] [<port>]...     SetEthernetSegment\n"
    "es del <esi>\n"
    "es role <esi> <bd> df|non-df [single-active]\n"
    "es peers <esi> [<address>]...            the other routers of the segment\n"
    "es nhg <esi> <bd> [single-active] [vtep|sid <address> | pe <address> <label>]...\n"
    "                                         the routers of a segment an address is behind\n"
    "etree role <port> leaf|root              E-Tree: what a port is\n"
    "etree leaf-label <n>                     the label of the leaves of this router, 0 for none\n"
    "etree leaf-arg <n>                       the same as the argument of a SID\n"
    "etree remote <bd> <address> leaf-only|mixed\n"
    "etree root-only <address> <label> on|off the router gets nothing of a leaf\n"
    "xc add <port> vtep <address> vni <n> | pe <address> label <n> | sid <address>\n"
    "       [local <vni, label or SID>] [vid <n>]\n"
    "xc del <port> [vid <n>]                  a cross-connect, of the port and one other PE\n"
    "watch [<events>] [<seconds>]             WatchFdb: prints what is learned and aged until\n"
    "                                         so many events came, or for so long, 2 s if\n"
    "                                         nothing is said\n"
    "nexthop <id> [via <address>] [ifindex <n>] [dev <name>] [label <n>]... [ttl pipe|uniform]\n"
    "           [seg <address>]... [mode encaps|insert] [backup <id>]\n"
    "           [gtp <address> gtp-src <address> teid <n>]\n"
    "           [vtep <address> vni <n> rmac <mac>]\n"
    "                                         the labels the outermost first; their TTL is that\n"
    "                                         of the packet (uniform) unless pipe is said; the\n"
    "                                         segments the first to be visited first; the\n"
    "                                         backup is the nexthop to go to when the interface\n"
    "                                         of this one is down\n"
    "ilm add <label> <id> swap|pop|pop-l3|pop-l2 [table <id>] [uniform]\n"
    "ilm del <label>                          an incoming label, by the nexthop <id>\n"
    "sid add <address>[/<len>] <behavior> [table <id>] [ifindex <n>] [nh6 <address>]\n"
    "           [nexthop <id>] [block <bits>] [node <bits>] [fun <bits>] [arg <bits>]\n"
    "           [psp] [usp] [usd]\n"
    "sid del <address>[/<len>]                a local SID; <behavior> is a name as the dump\n"
    "                                         prints it, End.DT46 or uN, or its number\n"
    "source <address>                         SetSrv6EncapSource\n"
    "replseg set <sid> [threshold <n>] [to <sid> [nexthop <id>] [local]]...\n"
    "replseg del <sid>                        a replication segment and its branches\n"
    "mirror add <ctx> <prefix> <behavior> [table <id>]\n"
    "mirror del <ctx> <prefix>                a mirror route of a context of End.M\n"
    "pdr add <address> <teid> [table <id>] [match <id>]\n"
    "pdr del <address> <teid> [match <id>]    a GTP-U tunnel which comes in\n"
    "bfd echo <discr> <local> <peer> <tx-us> <mult> <dev>\n"
    "bfd detect <discr> <detect-us>\n"
    "bfd no-echo|no-detect <discr>\n"
    "bfd watch [<events>] [<seconds>]         WatchBfd, as watch\n"
    "group <id> <nexthop-id>...\n"
    "route add <prefix> <id> [table <id>] [group]\n"
    "route del <prefix> [table <id>]\n"
    "neighbor <address> <mac> ifindex <n>\n"
    "dump l2|ipv4|ipv6|mpls|srv6|nexthop [table <id>] [resolve] [count]\n"
    "load <count> <id> [batch <n>] [table <id>] [del]\n"
    "                                         adds, or deletes, <count> prefixes of 24 bits from\n"
    "                                         1.0.0.0 on, one call at a time or <n> in a call,\n"
    "                                         and probes with GetStats meanwhile\n");
  return 2;
}

/* what --instance gave, sent with every call */
static std::string client_instance;

/* The first call of a client which names itself waits until what the last
   one left is removed, so such a client waits longer. */
static void
set_deadline (grpc::ClientContext *ctx, int seconds = 5)
{
  if (!client_instance.empty ())
    {
      seconds = std::max (seconds, 120);
      ctx->AddMetadata ("cradle-client-instance", client_instance);
    }
  ctx->set_deadline (std::chrono::system_clock::now () + std::chrono::seconds (seconds));
}

static int
report (const char *what, const grpc::Status &s)
{
  if (s.ok ())
    return 0;

  fprintf (stderr, "%s: status %d: %s\n", what, s.error_code (), s.error_message ().c_str ());
  return 1;
}

static int
stats (Cradle::Stub *stub)
{
  grpc::ClientContext ctx;
  cradle::v1::StatsRequest req;
  cradle::v1::StatsReply reply;
  grpc::Status s;

  set_deadline (&ctx);
  s = stub->GetStats (&ctx, req, &reply);
  if (!s.ok ())
    {
      fprintf (stderr, "GetStats: status %d: %s\n", s.error_code (), s.error_message ().c_str ());
      return 1;
    }

  for (const auto &e : reply.entries ())
    printf ("%s %llu\n", e.name ().c_str (), (unsigned long long) e.packets ());
  return 0;
}

static int
unimplemented (Cradle::Stub *stub)
{
  grpc::ClientContext ctx;
  cradle::v1::ReleaseIpRequest req;
  cradle::v1::Empty reply;
  grpc::Status s;

  set_deadline (&ctx);
  s = stub->ReleaseIp (&ctx, req, &reply);
  if (s.error_code () != grpc::StatusCode::UNIMPLEMENTED)
    {
      fprintf (stderr, "ReleaseIp: status %d, expected UNIMPLEMENTED\n", s.error_code ());
      return 1;
    }

  printf ("ReleaseIp: UNIMPLEMENTED\n");
  return 0;
}

static int
capabilities (Cradle::Stub *stub)
{
  grpc::ClientContext ctx;
  cradle::v1::CapabilitiesRequest req;
  cradle::v1::Capabilities reply;

  set_deadline (&ctx);
  if (report ("GetCapabilities", stub->GetCapabilities (&ctx, req, &reply)))
    return 1;

  printf ("engine %s\nversion %s\ninstance %llu\n", reply.engine ().c_str (),
	  reply.version ().c_str (), (unsigned long long) reply.instance ());
  for (const auto &f : reply.features ())
    printf ("feature %s\n", f.c_str ());
  return 0;
}

static int
resync (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;

  if (args.size () == 1 && args[0] == "begin")
    {
      cradle::v1::ResyncBeginRequest req;
      cradle::v1::Empty reply;

      set_deadline (&ctx);
      return report ("ResyncBegin", stub->ResyncBegin (&ctx, req, &reply));
    }

  if (args.size () == 1 && args[0] == "end")
    {
      cradle::v1::ResyncEndRequest req;
      cradle::v1::ResyncEndReply reply;

      /* it is answered when what is stale is gone */
      set_deadline (&ctx, 120);
      if (report ("ResyncEnd", stub->ResyncEnd (&ctx, req, &reply)))
	return 1;

      printf ("removed %llu routes, %llu nexthops, %llu ports\n",
	      (unsigned long long) reply.routes (), (unsigned long long) reply.nexthops (),
	      (unsigned long long) reply.ports ());
      return 0;
    }

  return usage ();
}

static int
summary (Cradle::Stub *stub)
{
  grpc::ClientContext ctx;
  cradle::v1::FibSummaryRequest req;
  cradle::v1::FibSummary reply;

  set_deadline (&ctx);
  if (report ("GetFibSummary", stub->GetFibSummary (&ctx, req, &reply)))
    return 1;

  printf ("fib4_mode %s\nroutes4 %llu\n", reply.fib4_mode ().c_str (),
	  (unsigned long long) reply.routes4 ());
  return 0;
}

static int
port (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () == 3 && args[0] == "set")
    {
      cradle::v1::Port req;

      req.set_name (args[1]);
      req.set_l3 (true);
      req.set_vrf_id (strtoul (args[2].c_str (), nullptr, 0));
      return report ("SetPort", stub->SetPort (&ctx, req, &reply));
    }

  if (args.size () == 3 && args[0] == "bridge")
    {
      cradle::v1::Port req;

      req.set_name (args[1]);
      req.set_vlan (strtoul (args[2].c_str (), nullptr, 0));
      return report ("SetPort", stub->SetPort (&ctx, req, &reply));
    }

  if (args.size () == 2 && args[0] == "del")
    {
      cradle::v1::PortDel req;

      req.set_name (args[1]);
      return report ("DelPort", stub->DelPort (&ctx, req, &reply));
    }

  return usage ();
}

static int
domain (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;
  cradle::v1::L2Domain req;

  if (args.empty ())
    return usage ();

  req.set_vlan (strtoul (args[0].c_str (), nullptr, 0));
  for (size_t i = 1; i < args.size (); i++)
    req.add_members (args[i]);

  set_deadline (&ctx);
  return report ("SetL2Domain", stub->SetL2Domain (&ctx, req, &reply));
}

static int
vni (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () == 3 && args[0] == "set")
    {
      cradle::v1::Vni req;

      req.set_vni (strtoul (args[1].c_str (), nullptr, 0));
      req.set_vlan (strtoul (args[2].c_str (), nullptr, 0));
      return report ("SetVni", stub->SetVni (&ctx, req, &reply));
    }

  if (args.size () == 4 && args[0] == "l3")
    {
      cradle::v1::Vni req;

      req.set_vni (strtoul (args[1].c_str (), nullptr, 0));
      req.set_l3 (true);
      req.set_vrf (strtoul (args[2].c_str (), nullptr, 0));
      req.set_rmac (args[3]);
      return report ("SetVni", stub->SetVni (&ctx, req, &reply));
    }

  if (args.size () == 2 && args[0] == "del")
    {
      cradle::v1::VniDel req;

      req.set_vni (strtoul (args[1].c_str (), nullptr, 0));
      return report ("DelVni", stub->DelVni (&ctx, req, &reply));
    }

  return usage ();
}

static int
vtep (Cradle::Stub *stub, const std::string &addr)
{
  grpc::ClientContext ctx;
  cradle::v1::VtepSource req;
  cradle::v1::Empty reply;

  req.set_addr (addr);
  set_deadline (&ctx);
  return report ("SetVtepSource", stub->SetVtepSource (&ctx, req, &reply));
}

/* "vtep|pe|sid <address> [label <n>] [esi <esi>] ...", from args[i] on: what
   the messages for an address and for a slot have in common. false if it is
   not that. */
template <typename Msg>
static bool
set_remote (const std::vector<std::string> &args, size_t i, Msg *req, bool is_fdb)
{
  if (i + 1 >= args.size ())
    return false;

  if (args[i] == "vtep")
    req->set_remote_vtep (args[i + 1]);
  else if (args[i] == "pe")
    req->set_remote_pe (args[i + 1]);
  else if (args[i] == "sid")
    req->set_remote_sid (args[i + 1]);
  else
    return false;

  for (i += 2; i < args.size (); i++)
    {
      if (args[i] == "label" && i + 1 < args.size ())
	req->set_remote_label (strtoul (args[++i].c_str (), nullptr, 0));
      else if (args[i] == "esi" && i + 1 < args.size ())
	req->set_esi (args[++i]);
      else if (!is_fdb)
	return false;
    }

  return true;
}

static int
fdb (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () >= 5 && args[0] == "add")
    {
      cradle::v1::FdbRemote req;

      req.set_mac (args[1]);
      req.set_bd (strtoul (args[2].c_str (), nullptr, 0));
      if (args[3] == "esi")
	req.set_esi (args[4]);
      else if (!set_remote (args, 3, &req, true))
	return usage ();
      for (size_t i = 5; i < args.size (); i++)
	{
	  if (args[i] == "leaf")
	    req.set_etree_leaf (true);
	  else if (args[i] == "nexthop" && i + 1 < args.size ())
	    req.set_nexthop_id (strtoul (args[++i].c_str (), nullptr, 0));
	  else if ((args[i] == "label" || args[i] == "esi") && i + 1 < args.size ())
	    i++;
	  else
	    return usage ();
	}
      return report ("AddFdbRemote", stub->AddFdbRemote (&ctx, req, &reply));
    }

  if (args.size () == 4 && args[0] == "local")
    {
      cradle::v1::FdbLocal req;

      req.set_mac (args[1]);
      req.set_bd (strtoul (args[2].c_str (), nullptr, 0));
      req.set_port (args[3]);
      return report ("AddFdbLocal", stub->AddFdbLocal (&ctx, req, &reply));
    }

  if (args.size () == 3 && args[0] == "del")
    {
      cradle::v1::FdbRemoteDel req;

      req.set_mac (args[1]);
      req.set_bd (strtoul (args[2].c_str (), nullptr, 0));
      return report ("DelFdbRemote", stub->DelFdbRemote (&ctx, req, &reply));
    }

  if (!args.empty () && args[0] == "flush")
    {
      cradle::v1::FdbFlush req;

      for (size_t i = 1; i < args.size (); i++)
	{
	  if (args[i] == "port" && i + 1 < args.size ())
	    req.set_port (args[++i]);
	  else if (args[i] == "bd" && i + 1 < args.size ())
	    req.set_vlan (strtoul (args[++i].c_str (), nullptr, 0));
	  else
	    return usage ();
	}
      return report ("FlushFdb", stub->FlushFdb (&ctx, req, &reply));
    }

  return usage ();
}

static int
slot (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::ReplSlot req;
  cradle::v1::Empty reply;

  if (args.size () < 4 || (args[0] != "add" && args[0] != "del"))
    return usage ();

  /* the label of the segment and the one of the leaves are of a slot alone */
  std::vector<std::string> rest;
  for (size_t i = 0; i < args.size (); i++)
    {
      if (args[i] == "esi-label" && i + 1 < args.size ())
	req.set_esi_label (strtoul (args[++i].c_str (), nullptr, 0));
      else if (args[i] == "leaf-label" && i + 1 < args.size ())
	req.set_etree_leaf_label (strtoul (args[++i].c_str (), nullptr, 0));
      else if (args[i] == "leaf-sid" && i + 1 < args.size ())
	req.set_etree_leaf_sid (args[++i]);
      else
	rest.push_back (args[i]);
    }

  req.set_bd (strtoul (args[1].c_str (), nullptr, 0));
  if (!set_remote (rest, 2, &req, false))
    return usage ();

  set_deadline (&ctx);
  if (args[0] == "add")
    return report ("AddReplSlot", stub->AddReplSlot (&ctx, req, &reply));
  return report ("DelReplSlot", stub->DelReplSlot (&ctx, req, &reply));
}

static int
etree (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () == 3 && args[0] == "role" && (args[2] == "leaf" || args[2] == "root"))
    {
      cradle::v1::EtreeRole req;

      req.set_port (args[1]);
      req.set_leaf (args[2] == "leaf");
      return report ("SetEtreeRole", stub->SetEtreeRole (&ctx, req, &reply));
    }

  if (args.size () == 2 && args[0] == "leaf-arg")
    {
      cradle::v1::EtreeLeafArg req;

      req.set_arg (strtoul (args[1].c_str (), nullptr, 0));
      return report ("SetEtreeLeafArg", stub->SetEtreeLeafArg (&ctx, req, &reply));
    }

  if (args.size () == 2 && args[0] == "leaf-label")
    {
      cradle::v1::EtreeLeafLabel req;

      req.set_label (strtoul (args[1].c_str (), nullptr, 0));
      return report ("SetEtreeLeafLabel", stub->SetEtreeLeafLabel (&ctx, req, &reply));
    }

  if (args.size () == 4 && args[0] == "remote" && (args[3] == "leaf-only" || args[3] == "mixed"))
    {
      cradle::v1::EtreeRemote req;

      req.set_bd (strtoul (args[1].c_str (), nullptr, 0));
      req.set_remote (args[2]);
      req.set_leaf_only (args[3] == "leaf-only");
      return report ("SetEtreeRemote", stub->SetEtreeRemote (&ctx, req, &reply));
    }

  if (args.size () == 4 && args[0] == "root-only" && (args[3] == "on" || args[3] == "off"))
    {
      cradle::v1::EtreeRootOnly req;

      req.set_remote (args[1]);
      req.set_label (strtoul (args[2].c_str (), nullptr, 0));
      req.set_root_only (args[3] == "on");
      return report ("SetEtreeRootOnly", stub->SetEtreeRootOnly (&ctx, req, &reply));
    }

  return usage ();
}

static int
es (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () >= 2 && args[0] == "set")
    {
      cradle::v1::EthernetSegment req;
      size_t i = 2;

      req.set_esi (args[1]);
      if (i + 1 < args.size () && args[i] == "label")
	{
	  req.set_esi_label (strtoul (args[i + 1].c_str (), nullptr, 0));
	  i += 2;
	}
      for (; i < args.size (); i++)
	req.add_ports (args[i]);
      return report ("SetEthernetSegment", stub->SetEthernetSegment (&ctx, req, &reply));
    }

  if (args.size () == 2 && args[0] == "del")
    {
      cradle::v1::EthernetSegmentDel req;

      req.set_esi (args[1]);
      return report ("DelEthernetSegment", stub->DelEthernetSegment (&ctx, req, &reply));
    }

  if (args.size () >= 4 && args[0] == "role" && (args[3] == "df" || args[3] == "non-df"))
    {
      cradle::v1::EsRole req;

      req.set_esi (args[1]);
      req.set_bd (strtoul (args[2].c_str (), nullptr, 0));
      req.set_df (args[3] == "df");
      if (args.size () == 5 && args[4] == "single-active")
	req.set_single_active (true);
      else if (args.size () != 4)
	return usage ();
      return report ("SetEsRole", stub->SetEsRole (&ctx, req, &reply));
    }

  if (args.size () >= 2 && args[0] == "peers")
    {
      cradle::v1::EsPeers req;

      req.set_esi (args[1]);
      for (size_t i = 2; i < args.size (); i++)
	req.add_vteps (args[i]);
      return report ("SetEsPeers", stub->SetEsPeers (&ctx, req, &reply));
    }

  if (args.size () >= 3 && args[0] == "nhg")
    {
      cradle::v1::EsNhg req;
      size_t i = 3;

      req.set_esi (args[1]);
      req.set_bd (strtoul (args[2].c_str (), nullptr, 0));
      if (i < args.size () && args[i] == "single-active")
	{
	  req.set_single_active (true);
	  i++;
	}
      while (i + 1 < args.size ())
	{
	  cradle::v1::EsNhgMember *m = req.add_members ();

	  if (args[i] == "vtep")
	    m->set_remote_vtep (args[i + 1]);
	  else if (args[i] == "sid")
	    m->set_remote_sid (args[i + 1]);
	  else if (args[i] == "pe" && i + 2 < args.size ())
	    {
	      m->set_remote_pe (args[i + 1]);
	      m->set_remote_label (strtoul (args[i + 2].c_str (), nullptr, 0));
	      i++;
	    }
	  else
	    return usage ();
	  i += 2;
	}
      if (i != args.size ())
	return usage ();
      return report ("SetEsNhg", stub->SetEsNhg (&ctx, req, &reply));
    }

  return usage ();
}

/* What comes back under `local` is of the kind of the remote: a VNI from a
   VTEP, a label from a PE, a SID otherwise. */
static int
xc (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () >= 2 && args[0] == "del")
    {
      cradle::v1::XconnectDel req;

      req.set_port (args[1]);
      if (args.size () == 4 && args[2] == "vid")
	req.set_vid (strtoul (args[3].c_str (), nullptr, 0));
      else if (args.size () != 2)
	return usage ();
      return report ("DelXconnect", stub->DelXconnect (&ctx, req, &reply));
    }

  if (args.size () >= 4 && args[0] == "add")
    {
      cradle::v1::Xconnect req;

      req.set_port (args[1]);
      if (args[2] == "vtep")
	req.set_remote_vtep (args[3]);
      else if (args[2] == "pe")
	req.set_remote_pe (args[3]);
      else if (args[2] == "sid")
	req.set_remote_sid (args[3]);
      else
	return usage ();

      for (size_t i = 4; i + 1 < args.size (); i += 2)
	{
	  unsigned long n = strtoul (args[i + 1].c_str (), nullptr, 0);

	  if (args[i] == "vni")
	    req.set_remote_vni (n);
	  else if (args[i] == "label")
	    req.set_remote_label (n);
	  else if (args[i] == "vid")
	    req.set_vid (n);
	  else if (args[i] == "local" && args[2] == "vtep")
	    req.set_local_vni (n);
	  else if (args[i] == "local" && args[2] == "pe")
	    req.set_local_label (n);
	  else if (args[i] == "local")
	    req.set_local_sid (args[i + 1]);
	  else
	    return usage ();
	}
      if (args.size () % 2)
	return usage ();
      return report ("AddXconnect", stub->AddXconnect (&ctx, req, &reply));
    }

  return usage ();
}

/* WatchFdb has no end: the client ends it, when it has read so many events
   or after so long. Either is what a test waits for, so both are fine. */
static int
watch (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  long want = args.size () > 0 ? atol (args[0].c_str ()) : 0;
  double seconds = args.size () > 1 ? atof (args[1].c_str ()) : 2;
  grpc::ClientContext ctx;
  cradle::v1::WatchFdbRequest req;
  cradle::v1::FdbEvent e;
  long n = 0;

  if (args.size () > 2)
    return usage ();

  if (!client_instance.empty ())
    ctx.AddMetadata ("cradle-client-instance", client_instance);
  ctx.set_deadline (std::chrono::system_clock::now () +
		    std::chrono::milliseconds ((long) (seconds * 1000)));

  std::unique_ptr<grpc::ClientReader<cradle::v1::FdbEvent> > reader = stub->WatchFdb (&ctx, req);

  while (reader->Read (&e))
    {
      printf ("%s %s bd %u ifindex %u\n", e.event () ? "aged" : "learned", e.mac ().c_str (),
	      e.bd (), e.port ());
      fflush (stdout);
      if (++n == want)
	{
	  ctx.TryCancel ();
	  break;
	}
    }

  grpc::Status s = reader->Finish ();

  if (s.error_code () != grpc::StatusCode::CANCELLED &&
      s.error_code () != grpc::StatusCode::DEADLINE_EXCEEDED)
    {
      report ("WatchFdb", s);
      return 1;
    }

  printf ("events %ld\n", n);
  return 0;
}

static int behavior_number (const std::string &name, uint32_t *behavior);

static int
replseg (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  if (args.size () < 2)
    return usage ();

  set_deadline (&ctx);

  if (args[0] == "del" && args.size () == 2)
    {
      cradle::v1::ReplSegDel req;

      req.set_sid (args[1]);
      return report ("DelReplSeg", stub->DelReplSeg (&ctx, req, &reply));
    }

  if (args[0] != "set")
    return usage ();

  cradle::v1::ReplSeg req;
  cradle::v1::ReplSegBranch *branch = nullptr;

  req.set_sid (args[1]);
  for (size_t i = 2; i < args.size (); i++)
    {
      if (args[i] == "local" && branch)
	branch->set_local (true);
      else if (i + 1 == args.size ())
	return usage ();
      else if (args[i] == "threshold")
	req.set_hop_limit_threshold (strtoul (args[++i].c_str (), nullptr, 0));
      else if (args[i] == "to")
	{
	  branch = req.add_branches ();
	  branch->set_sid (args[++i]);
	}
      else if (args[i] == "nexthop" && branch)
	branch->set_nexthop_id (strtoul (args[++i].c_str (), nullptr, 0));
      else
	return usage ();
    }

  return report ("SetReplSeg", stub->SetReplSeg (&ctx, req, &reply));
}

/* "address/length" into the two */
static bool
split_prefix (const std::string &s, std::string *addr, uint32_t *len)
{
  size_t slash = s.find ('/');

  if (slash == std::string::npos)
    return false;
  *addr = s.substr (0, slash);
  *len = strtoul (s.c_str () + slash + 1, nullptr, 10);
  return true;
}

static int
mirror (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;
  std::string prefix;
  uint32_t len = 0;

  if (args.size () < 3 || !split_prefix (args[2], &prefix, &len))
    return usage ();

  set_deadline (&ctx);

  if (args[0] == "del" && args.size () == 3)
    {
      cradle::v1::MirrorRouteDel req;

      req.set_ctx (strtoul (args[1].c_str (), nullptr, 0));
      req.set_prefix (prefix);
      req.set_prefix_len (len);
      return report ("DelMirrorRoute", stub->DelMirrorRoute (&ctx, req, &reply));
    }

  if (args[0] != "add" || args.size () < 4 || args.size () % 2)
    return usage ();

  cradle::v1::MirrorRoute req;
  uint32_t behavior = 0;

  if (behavior_number (args[3], &behavior) < 0)
    return usage ();
  req.set_ctx (strtoul (args[1].c_str (), nullptr, 0));
  req.set_prefix (prefix);
  req.set_prefix_len (len);
  req.set_behavior (behavior);
  for (size_t i = 4; i + 1 < args.size (); i += 2)
    {
      if (args[i] != "table")
	return usage ();
      req.set_vrf_table_id (strtoul (args[i + 1].c_str (), nullptr, 0));
    }

  return report ("AddMirrorRoute", stub->AddMirrorRoute (&ctx, req, &reply));
}

static int
pdr (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;
  uint32_t table = 0, match = 0;

  if (args.size () < 3 || args.size () % 2 == 0 || (args[0] != "add" && args[0] != "del"))
    return usage ();

  for (size_t i = 3; i + 1 < args.size (); i += 2)
    {
      if (args[i] == "table" && args[0] == "add")
	table = strtoul (args[i + 1].c_str (), nullptr, 0);
      else if (args[i] == "match")
	match = strtoul (args[i + 1].c_str (), nullptr, 0);
      else
	return usage ();
    }

  set_deadline (&ctx);

  if (args[0] == "del")
    {
      cradle::v1::GtpPdrDel req;

      req.set_dst (args[1]);
      req.set_teid (strtoul (args[2].c_str (), nullptr, 0));
      req.set_match_vrf (match);
      return report ("DelGtpPdr", stub->DelGtpPdr (&ctx, req, &reply));
    }

  cradle::v1::GtpPdr req;

  req.set_dst (args[1]);
  req.set_teid (strtoul (args[2].c_str (), nullptr, 0));
  req.set_vrf (table);
  req.set_match_vrf (match);
  return report ("AddGtpPdr", stub->AddGtpPdr (&ctx, req, &reply));
}

static int
bfd (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  if (args.empty ())
    return usage ();

  if (args[0] == "watch")
    {
      long want = args.size () > 1 ? atol (args[1].c_str ()) : 0;
      double seconds = args.size () > 2 ? atof (args[2].c_str ()) : 2;
      cradle::v1::WatchBfdRequest req;
      cradle::v1::BfdEvent e;
      long n = 0;

      if (args.size () > 3)
	return usage ();

      if (!client_instance.empty ())
	ctx.AddMetadata ("cradle-client-instance", client_instance);
      ctx.set_deadline (std::chrono::system_clock::now () +
			std::chrono::milliseconds ((long) (seconds * 1000)));

      std::unique_ptr<grpc::ClientReader<cradle::v1::BfdEvent> > reader =
	stub->WatchBfd (&ctx, req);

      while (reader->Read (&e))
	{
	  printf ("%s %u\n", e.kind () ? "detect-down" : "echo-down", e.discr ());
	  fflush (stdout);
	  if (++n == want)
	    {
	      ctx.TryCancel ();
	      break;
	    }
	}

      grpc::Status s = reader->Finish ();

      if (s.error_code () != grpc::StatusCode::CANCELLED &&
	  s.error_code () != grpc::StatusCode::DEADLINE_EXCEEDED)
	{
	  report ("WatchBfd", s);
	  return 1;
	}

      printf ("events %ld\n", n);
      return 0;
    }

  set_deadline (&ctx);

  if (args[0] == "echo" && args.size () == 7)
    {
      cradle::v1::BfdEcho req;

      req.set_discr (strtoul (args[1].c_str (), nullptr, 0));
      req.set_local (args[2]);
      req.set_peer (args[3]);
      req.set_tx_us (strtoul (args[4].c_str (), nullptr, 0));
      req.set_detect_mult (strtoul (args[5].c_str (), nullptr, 0));
      req.set_oif (args[6]);
      return report ("ArmBfdEcho", stub->ArmBfdEcho (&ctx, req, &reply));
    }

  if (args[0] == "detect" && args.size () == 3)
    {
      cradle::v1::BfdDetect req;

      req.set_discr (strtoul (args[1].c_str (), nullptr, 0));
      req.set_detect_us (strtoul (args[2].c_str (), nullptr, 0));
      return report ("ArmBfdDetect", stub->ArmBfdDetect (&ctx, req, &reply));
    }

  if ((args[0] == "no-echo" || args[0] == "no-detect") && args.size () == 2)
    {
      cradle::v1::BfdKey req;

      req.set_discr (strtoul (args[1].c_str (), nullptr, 0));
      if (args[0] == "no-echo")
	return report ("DisarmBfdEcho", stub->DisarmBfdEcho (&ctx, req, &reply));
      return report ("DisarmBfdDetect", stub->DisarmBfdDetect (&ctx, req, &reply));
    }

  return usage ();
}

static int
nexthop (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Nexthop req;
  cradle::v1::Empty reply;

  if (args.empty () || args.size () % 2 == 0)
    return usage ();

  req.set_id (strtoul (args[0].c_str (), nullptr, 0));
  for (size_t i = 1; i + 1 < args.size (); i += 2)
    {
      const std::string &value = args[i + 1];

      if (args[i] == "via")
	{
	  req.set_gateway (value);
	  req.set_v6 (value.find (':') != std::string::npos);
	}
      else if (args[i] == "ifindex")
	req.set_oif_index (strtoul (value.c_str (), nullptr, 0));
      else if (args[i] == "dev")
	req.set_oif (value);
      else if (args[i] == "label")
	req.add_labels (strtoul (value.c_str (), nullptr, 0));
      else if (args[i] == "ttl" && (value == "pipe" || value == "uniform"))
	req.set_mpls_pipe_ttl (value == "pipe");
      else if (args[i] == "seg")
	req.add_segs (value);
      else if (args[i] == "mode" && (value == "encaps" || value == "insert"))
	req.set_encap_mode (value == "insert" ? 2 : 0);
      else if (args[i] == "backup")
	req.set_backup_id (strtoul (value.c_str (), nullptr, 0));
      else if (args[i] == "gtp")
	req.set_gtp_dst (value);
      else if (args[i] == "gtp-src")
	req.set_gtp_src (value);
      else if (args[i] == "teid")
	req.set_gtp_teid (strtoul (value.c_str (), nullptr, 0));
      else if (args[i] == "vtep")
	req.set_vxlan_vtep (value);
      else if (args[i] == "vni")
	req.set_vxlan_l3vni (strtoul (value.c_str (), nullptr, 0));
      else if (args[i] == "rmac")
	req.set_vxlan_rmac (value);
      else
	return usage ();
    }

  set_deadline (&ctx);
  return report ("SetNexthop", stub->SetNexthop (&ctx, req, &reply));
}

/* LocalSid.behavior by the name the dump prints, the SRV6_BH_* of the
   contract in their order */
static const std::vector<std::string> sid_behaviors = {
  "End",   "End.X",   "End.DT4",  "End.DT6",  "End.DT46", "End.B6.Encaps", "uN",
  "uA",	   "uA.lib",  "End.DT2U", "End.DT2M", "End.M",	  "End.Replace",   "End.X.Replace",
  "End.T", "End.DX4", "End.DX6",  "End.DX2",  "End.DX2V", "End.Replicate",
};

/* The number of a behaviour from its name, or from the number itself. */
static int
behavior_number (const std::string &name, uint32_t *behavior)
{
  char *end;

  for (*behavior = 0; *behavior < sid_behaviors.size (); (*behavior)++)
    if (sid_behaviors[*behavior] == name)
      return 0;

  *behavior = strtoul (name.c_str (), &end, 0);
  return *end || end == name.c_str () ? -1 : 0;
}

/* "address" or "address/length" */
template <typename Sid>
static void
set_sid (const std::string &arg, Sid *req)
{
  size_t slash = arg.find ('/');

  req->set_sid (arg.substr (0, slash));
  req->set_prefix_len (slash == std::string::npos ? 128 :
						    strtoul (arg.c_str () + slash + 1, nullptr, 0));
}

static int
sid (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () == 2 && args[0] == "del")
    {
      cradle::v1::LocalSidDel req;

      set_sid (args[1], &req);
      return report ("DelLocalSid", stub->DelLocalSid (&ctx, req, &reply));
    }

  if (args.size () >= 3 && args[0] == "add")
    {
      cradle::v1::LocalSid req;
      uint32_t behavior = 0;

      set_sid (args[1], &req);

      if (behavior_number (args[2], &behavior) < 0)
	return usage ();
      req.set_behavior (behavior);

      for (size_t i = 3; i < args.size (); i++)
	{
	  if (args[i] == "psp" || args[i] == "usp" || args[i] == "usd")
	    {
	      req.set_flavors (req.flavors () | (args[i] == "psp" ? 1 : args[i] == "usp" ? 2 : 4));
	      continue;
	    }
	  if (i + 1 >= args.size ())
	    return usage ();

	  const std::string &value = args[i + 1];

	  if (args[i] == "table")
	    req.set_vrf_table_id (strtoul (value.c_str (), nullptr, 0));
	  else if (args[i] == "ifindex")
	    req.set_oif (strtoul (value.c_str (), nullptr, 0));
	  else if (args[i] == "nh6")
	    req.set_nh6 (value);
	  else if (args[i] == "nexthop")
	    req.set_nexthop_id (strtoul (value.c_str (), nullptr, 0));
	  else if (args[i] == "block")
	    req.set_lb_bits (strtoul (value.c_str (), nullptr, 0));
	  else if (args[i] == "arg")
	    req.set_arg_bits (strtoul (value.c_str (), nullptr, 0));
	  else if (args[i] == "node")
	    req.set_ln_bits (strtoul (value.c_str (), nullptr, 0));
	  else if (args[i] == "fun")
	    req.set_fun_bits (strtoul (value.c_str (), nullptr, 0));
	  else
	    return usage ();
	  i++;
	}

      return report ("AddLocalSid", stub->AddLocalSid (&ctx, req, &reply));
    }

  return usage ();
}

static int
source (Cradle::Stub *stub, const std::string &addr)
{
  grpc::ClientContext ctx;
  cradle::v1::Srv6EncapSource req;
  cradle::v1::Empty reply;

  req.set_addr (addr);
  set_deadline (&ctx);
  return report ("SetSrv6EncapSource", stub->SetSrv6EncapSource (&ctx, req, &reply));
}

static int
ilm (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  static const std::vector<std::string> actions = { "swap", "pop-l3", "pop", "pop-l2" };
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  set_deadline (&ctx);

  if (args.size () == 2 && args[0] == "del")
    {
      cradle::v1::IlmDel req;

      req.set_in_label (strtoul (args[1].c_str (), nullptr, 0));
      return report ("DelIlm", stub->DelIlm (&ctx, req, &reply));
    }

  if (args.size () >= 4 && args[0] == "add")
    {
      cradle::v1::Ilm req;
      uint32_t action = 0;

      req.set_in_label (strtoul (args[1].c_str (), nullptr, 0));
      req.set_nexthop_id (strtoul (args[2].c_str (), nullptr, 0));

      while (action < actions.size () && actions[action] != args[3])
	action++;
      if (action == actions.size ())
	return usage ();
      req.set_action (action);

      for (size_t i = 4; i < args.size (); i++)
	{
	  if (args[i] == "table" && i + 1 < args.size ())
	    req.set_vrf_table_id (strtoul (args[++i].c_str (), nullptr, 0));
	  else if (args[i] == "uniform")
	    req.set_ttl_uniform (true);
	  else
	    return usage ();
	}

      return report ("AddIlm", stub->AddIlm (&ctx, req, &reply));
    }

  return usage ();
}

static int
group (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::NexthopGroup req;
  cradle::v1::Empty reply;

  if (args.empty ())
    return usage ();

  req.set_id (strtoul (args[0].c_str (), nullptr, 0));
  for (size_t i = 1; i < args.size (); i++)
    req.add_members (strtoul (args[i].c_str (), nullptr, 0));

  set_deadline (&ctx);
  return report ("SetNexthopGroup", stub->SetNexthopGroup (&ctx, req, &reply));
}

static int
route (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;
  bool is_add = !args.empty () && args[0] == "add";
  size_t i = is_add ? 3 : 2;
  bool is_group = false;
  uint32_t table = 0;

  if (args.size () < i || (!is_add && args[0] != "del"))
    return usage ();

  const std::string &prefix = args[1];
  bool is_ip6 = prefix.find (':') != std::string::npos;

  for (; i < args.size (); i++)
    {
      if (args[i] == "table" && i + 1 < args.size ())
	table = strtoul (args[++i].c_str (), nullptr, 0);
      else if (args[i] == "group" && is_add)
	is_group = true;
      else
	return usage ();
    }

  set_deadline (&ctx);

  if (is_add)
    {
      uint32_t id = strtoul (args[2].c_str (), nullptr, 0);

      if (is_ip6)
	{
	  cradle::v1::Route6 req;

	  req.set_prefix (prefix);
	  req.set_nexthop_id (id);
	  req.set_flags (is_group ? 8 : 0);
	  req.set_vrf_table_id (table);
	  return report ("AddRoute6", stub->AddRoute6 (&ctx, req, &reply));
	}

      cradle::v1::Route4 req;

      req.set_prefix (prefix);
      req.set_nexthop_id (id);
      req.set_flags (is_group ? 8 : 0);
      req.set_vrf_table_id (table);
      return report ("AddRoute4", stub->AddRoute4 (&ctx, req, &reply));
    }

  if (is_ip6)
    {
      cradle::v1::Route6Del req;

      req.set_prefix (prefix);
      req.set_vrf_table_id (table);
      return report ("DelRoute6", stub->DelRoute6 (&ctx, req, &reply));
    }

  cradle::v1::Route4Del req;

  req.set_prefix (prefix);
  req.set_vrf_table_id (table);
  return report ("DelRoute4", stub->DelRoute4 (&ctx, req, &reply));
}

static int
neighbor (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::Empty reply;

  if (args.size () != 4 || args[2] != "ifindex")
    return usage ();

  uint32_t ifindex = strtoul (args[3].c_str (), nullptr, 0);

  set_deadline (&ctx);

  if (args[0].find (':') != std::string::npos)
    {
      cradle::v1::Neighbor6 req;

      req.set_ip (args[0]);
      req.set_mac (args[1]);
      req.set_oif_index (ifindex);
      return report ("SetNeighbor6", stub->SetNeighbor6 (&ctx, req, &reply));
    }

  cradle::v1::Neighbor4 req;

  req.set_ip (args[0]);
  req.set_mac (args[1]);
  req.set_oif_index (ifindex);
  return report ("SetNeighbor4", stub->SetNeighbor4 (&ctx, req, &reply));
}

/* the labels of a nexthop, if it has any */
template <typename Labels>
static void
print_labels (const Labels &labels)
{
  if (labels.empty ())
    return;

  printf (" labels");
  for (uint32_t label : labels)
    printf (" %u", label);
}

static int
dump (Cradle::Stub *stub, const std::vector<std::string> &args)
{
  grpc::ClientContext ctx;
  cradle::v1::DumpRequest req;
  cradle::v1::DumpEntry e;
  bool count_only = false;
  long n = 0;

  if (args.empty ())
    return usage ();

  if (args[0] == "l2")
    req.set_table (cradle::v1::DUMP_L2);
  else if (args[0] == "ipv4")
    req.set_table (cradle::v1::DUMP_IPV4);
  else if (args[0] == "ipv6")
    req.set_table (cradle::v1::DUMP_IPV6);
  else if (args[0] == "nexthop")
    req.set_table (cradle::v1::DUMP_NEXTHOP);
  else if (args[0] == "mpls")
    req.set_table (cradle::v1::DUMP_MPLS);
  else if (args[0] == "srv6")
    req.set_table (cradle::v1::DUMP_SRV6);
  else
    return usage ();

  for (size_t i = 1; i < args.size (); i++)
    {
      if (args[i] == "table" && i + 1 < args.size ())
	req.set_vrf (strtoul (args[++i].c_str (), nullptr, 0));
      else if (args[i] == "resolve")
	req.set_resolve (true);
      else if (args[i] == "count")
	count_only = true;
      else
	return usage ();
    }

  set_deadline (&ctx, 120);

  std::unique_ptr<grpc::ClientReader<cradle::v1::DumpEntry> > reader = stub->Dump (&ctx, req);

  while (reader->Read (&e))
    {
      n++;
      if (count_only)
	continue;

      if (e.has_fib ())
	{
	  const auto &f = e.fib ();

	  printf ("%s table %u id %u flags %u", f.prefix ().c_str (), f.vrf (), f.nexthop_id (),
		  f.flags ());
	  if (f.has_nh ())
	    {
	      printf (" via '%s' ifindex %u nh-flags %u", f.nh ().gateway ().c_str (),
		      f.nh ().oif (), f.nh ().flags ());
	      print_labels (f.nh ().labels ());
	    }
	  printf ("\n");
	}
      else if (e.has_fdb ())
	{
	  const auto &f = e.fdb ();

	  printf ("fdb %s bd %u ifindex %u flags %u", f.mac ().c_str (), f.vlan (), f.oif (),
		  f.flags ());
	  if (!f.remote_sid ().empty ())
	    printf (" remote %s", f.remote_sid ().c_str ());
	  printf ("\n");
	}
      else if (e.has_mpls ())
	{
	  const auto &m = e.mpls ();

	  printf ("label %u %s id %u table %u", m.label (), m.op ().c_str (), m.nexthop_id (),
		  m.vrf ());
	  if (m.has_nh ())
	    {
	      printf (" via '%s' ifindex %u nh-flags %u", m.nh ().gateway ().c_str (),
		      m.nh ().oif (), m.nh ().flags ());
	      print_labels (m.nh ().labels ());
	    }
	  printf ("\n");
	}
      else if (e.has_srv6_localsid ())
	{
	  const auto &l = e.srv6_localsid ();

	  printf ("sid %s/%u %s flavors %u table %u id %u", l.sid ().c_str (), l.prefix_len (),
		  l.behavior ().c_str (), l.flavors (), l.vrf (), l.nexthop_id ());
	  if (l.has_nh ())
	    printf (" via '%s' ifindex %u nh-flags %u", l.nh ().gateway ().c_str (), l.nh ().oif (),
		    l.nh ().flags ());
	  printf ("\n");
	}
      else if (e.has_srv6_encap ())
	{
	  const auto &c = e.srv6_encap ();

	  printf ("segs id %u %s", c.nexthop_id (), c.mode ().c_str ());
	  for (const std::string &seg : c.segs ())
	    printf (" %s", seg.c_str ());
	  printf ("\n");
	}
      else if (e.has_nexthop ())
	{
	  const auto &h = e.nexthop ();

	  if (h.group_size ())
	    {
	      printf ("group %u members", h.id ());
	      for (uint32_t m : h.group ())
		printf (" %u", m);
	      printf ("\n");
	    }
	  else
	    {
	      printf ("nexthop %u via '%s' ifindex %u flags %u backup %u", h.id (),
		      h.gateway ().c_str (), h.oif (), h.flags (), h.backup_id ());
	      print_labels (h.labels ());
	      printf ("\n");
	    }
	}
    }

  if (report ("Dump", reader->Finish ()))
    return 1;

  printf ("entries %ld\n", n);
  return 0;
}

/* the i-th prefix of the load */
static std::string
load_prefix (long i)
{
  uint32_t a = (1u << 24) + ((uint32_t) i << 8);
  char buf[32];

  snprintf (buf, sizeof (buf), "%u.%u.%u.0/24", a >> 24, (a >> 16) & 255, (a >> 8) & 255);
  return buf;
}

/* Adds or deletes routes as fast as the server takes them, one call in
   flight, which is how a control plane which waits for each answer sends
   them. A second thread probes with GetStats, as the control plane does, and
   its latency is what a busy main thread costs a client. */
static int
load (const std::shared_ptr<grpc::Channel> &channel, const std::vector<std::string> &args)
{
  std::unique_ptr<Cradle::Stub> stub = Cradle::NewStub (channel);
  long count, batch = 0, n_failed = 0;
  uint32_t id, table = 0;
  bool is_del = false;

  if (args.size () < 2)
    return usage ();

  count = atol (args[0].c_str ());
  id = strtoul (args[1].c_str (), nullptr, 0);

  for (size_t i = 2; i < args.size (); i++)
    {
      if (args[i] == "batch" && i + 1 < args.size ())
	batch = atol (args[++i].c_str ());
      else if (args[i] == "table" && i + 1 < args.size ())
	table = strtoul (args[++i].c_str (), nullptr, 0);
      else if (args[i] == "del")
	is_del = true;
      else
	return usage ();
    }

  if (count < 0 || count > (222L << 16) || (is_del && batch))
    return usage ();

  std::atomic<bool> done{ false };
  std::vector<double> probes;
  long probes_failed = 0;

  std::thread prober ([&] {
    std::unique_ptr<Cradle::Stub> probe_stub = Cradle::NewStub (channel);

    while (!done.load ())
      {
	grpc::ClientContext ctx;
	cradle::v1::StatsRequest req;
	cradle::v1::StatsReply reply;
	auto t0 = Clock::now ();

	set_deadline (&ctx);
	if (probe_stub->GetStats (&ctx, req, &reply).ok ())
	  probes.push_back (std::chrono::duration<double> (Clock::now () - t0).count ());
	else
	  probes_failed++;

	std::this_thread::sleep_for (std::chrono::milliseconds (5));
      }
  });

  auto start = Clock::now ();
  std::string first_error;

  auto failed = [&] (const grpc::Status &s, long n) {
    if (first_error.empty ())
      first_error = "status " + std::to_string (s.error_code ()) + ": " + s.error_message ();
    n_failed += n;
  };

  for (long i = 0; i < count;)
    {
      grpc::ClientContext ctx;
      cradle::v1::Empty reply;
      grpc::Status s;

      set_deadline (&ctx, 60);

      if (is_del)
	{
	  cradle::v1::Route4Del req;

	  req.set_prefix (load_prefix (i++));
	  req.set_vrf_table_id (table);
	  s = stub->DelRoute4 (&ctx, req, &reply);
	  if (!s.ok ())
	    failed (s, 1);
	}
      else if (batch)
	{
	  cradle::v1::Route4Batch req;
	  long n = std::min (batch, count - i);

	  for (long j = 0; j < n; j++)
	    {
	      cradle::v1::Route4 *r = req.add_routes ();

	      r->set_prefix (load_prefix (i++));
	      r->set_nexthop_id (id);
	      r->set_vrf_table_id (table);
	    }
	  s = stub->AddRoute4Batch (&ctx, req, &reply);
	  if (!s.ok ())
	    failed (s, 1);
	}
      else
	{
	  cradle::v1::Route4 req;

	  req.set_prefix (load_prefix (i++));
	  req.set_nexthop_id (id);
	  req.set_vrf_table_id (table);
	  s = stub->AddRoute4 (&ctx, req, &reply);
	  if (!s.ok ())
	    failed (s, 1);
	}
    }

  double elapsed = std::chrono::duration<double> (Clock::now () - start).count ();

  done.store (true);
  prober.join ();

  printf ("%s %ld routes, %ld calls failed, %.3f s, %.0f routes/s\n", is_del ? "deleted" : "added",
	  count, n_failed, elapsed, count / elapsed);
  if (!first_error.empty ())
    printf ("first failure: %s\n", first_error.c_str ());

  std::sort (probes.begin (), probes.end ());
  if (!probes.empty ())
    printf ("probes %zu ok, %ld failed, latency us: p50 %.0f p99 %.0f max %.0f\n", probes.size (),
	    probes_failed, probes[probes.size () / 2] * 1e6,
	    probes[probes.size () * 99 / 100] * 1e6, probes.back () * 1e6);

  return n_failed ? 1 : 0;
}

static int
bench (const std::shared_ptr<grpc::Channel> &channel, long n_calls, long n_threads)
{
  std::vector<std::thread> threads;
  std::vector<double> latencies;
  std::map<int, long> failures;
  std::mutex lock;
  std::atomic<long> next{ 0 };
  auto start = Clock::now ();

  for (long t = 0; t < n_threads; t++)
    threads.emplace_back ([&] {
      std::unique_ptr<Cradle::Stub> stub = Cradle::NewStub (channel);
      std::vector<double> mine;
      std::map<int, long> failed;

      while (next.fetch_add (1) < n_calls)
	{
	  grpc::ClientContext ctx;
	  cradle::v1::StatsRequest req;
	  cradle::v1::StatsReply reply;
	  auto t0 = Clock::now ();
	  grpc::Status s;

	  set_deadline (&ctx);
	  s = stub->GetStats (&ctx, req, &reply);
	  if (s.ok ())
	    mine.push_back (std::chrono::duration<double> (Clock::now () - t0).count ());
	  else
	    failed[s.error_code ()]++;
	}

      std::lock_guard<std::mutex> guard (lock);
      latencies.insert (latencies.end (), mine.begin (), mine.end ());
      for (const auto &f : failed)
	failures[f.first] += f.second;
    });

  for (auto &t : threads)
    t.join ();

  double elapsed = std::chrono::duration<double> (Clock::now () - start).count ();
  long n_failed = 0;

  for (const auto &f : failures)
    {
      printf ("failed with status %d: %ld\n", f.first, f.second);
      n_failed += f.second;
    }

  std::sort (latencies.begin (), latencies.end ());
  printf ("calls %zu ok, %ld failed, %.3f s, %.0f calls/s\n", latencies.size (), n_failed, elapsed,
	  latencies.size () / elapsed);
  if (!latencies.empty ())
    printf ("latency us: p50 %.0f p99 %.0f max %.0f\n", latencies[latencies.size () / 2] * 1e6,
	    latencies[latencies.size () * 99 / 100] * 1e6, latencies.back () * 1e6);

  return n_failed ? 1 : 0;
}

int
main (int argc, char **argv)
{
  if (argc >= 3 && std::string (argv[1]) == "--instance")
    {
      client_instance = argv[2];
      argv += 2;
      argc -= 2;
    }

  if (argc < 3)
    return usage ();

  grpc::ChannelArguments channel_args;

  /* a batch of the load is larger than what a channel sends by default */
  channel_args.SetMaxSendMessageSize (64 << 20);

  std::shared_ptr<grpc::Channel> channel = grpc::CreateCustomChannel (
    std::string ("unix:") + argv[1], grpc::InsecureChannelCredentials (), channel_args);
  std::unique_ptr<Cradle::Stub> stub = Cradle::NewStub (channel);
  std::string command = argv[2];
  std::vector<std::string> args (argv + 3, argv + argc);

  if (command == "stats" && args.empty ())
    return stats (stub.get ());
  if (command == "summary" && args.empty ())
    return summary (stub.get ());
  if (command == "capabilities" && args.empty ())
    return capabilities (stub.get ());
  if (command == "resync")
    return resync (stub.get (), args);
  if (command == "unimplemented" && args.empty ())
    return unimplemented (stub.get ());
  if (command == "bench" && args.size () == 2)
    return bench (channel, atol (argv[3]), atol (argv[4]));
  if (command == "port")
    return port (stub.get (), args);
  if (command == "domain")
    return domain (stub.get (), args);
  if (command == "vni")
    return vni (stub.get (), args);
  if (command == "vtep" && args.size () == 1)
    return vtep (stub.get (), args[0]);
  if (command == "fdb")
    return fdb (stub.get (), args);
  if (command == "slot")
    return slot (stub.get (), args);
  if (command == "es")
    return es (stub.get (), args);
  if (command == "etree")
    return etree (stub.get (), args);
  if (command == "xc")
    return xc (stub.get (), args);
  if (command == "watch")
    return watch (stub.get (), args);
  if (command == "nexthop")
    return nexthop (stub.get (), args);
  if (command == "ilm")
    return ilm (stub.get (), args);
  if (command == "sid")
    return sid (stub.get (), args);
  if (command == "source" && args.size () == 1)
    return source (stub.get (), args[0]);
  if (command == "replseg")
    return replseg (stub.get (), args);
  if (command == "mirror")
    return mirror (stub.get (), args);
  if (command == "pdr")
    return pdr (stub.get (), args);
  if (command == "bfd")
    return bfd (stub.get (), args);
  if (command == "group")
    return group (stub.get (), args);
  if (command == "route")
    return route (stub.get (), args);
  if (command == "neighbor")
    return neighbor (stub.get (), args);
  if (command == "dump")
    return dump (stub.get (), args);
  if (command == "load")
    return load (channel, args);

  return usage ();
}
