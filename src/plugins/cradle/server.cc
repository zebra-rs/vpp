/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/*
 * The gRPC side of the plugin, see bridge.h. Nothing here includes a header
 * of VPP or calls a function of VPP.
 *
 * The control thread owns the server: it starts it, gives the replies of the
 * main thread to grpc++, and stops it. The threads of grpc++ are created by
 * the control thread or by each other, so they inherit its signal mask and
 * its CPU affinity, which is that of the main thread of VPP: they stay off
 * the cores of the workers.
 */

#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <grpc/grpc.h>
#include <grpcpp/grpcpp.h>

#include "cradle.grpc.pb.h"

extern "C"
{
#include <cradle/bridge.h>
}

namespace
{

using cradle::v1::Cradle;

/* The largest request, which is a batch of routes: about two million of
   them. grpc++ takes 4 MB unless it is told. */
const int kMaxRequestSize = 64 << 20;

/* how long the calls which are in flight get to finish when VPP stops */
const auto kStopTimeout = std::chrono::seconds (2);

class Server;

/* The metadata a client says which one it is with, see the sessions of
   cradle.c. */
const char kClientInstance[] = "cradle-client-instance";

/* A request which the main thread answers, and the call it belongs to. */
class Pending
{
public:
  Pending (grpc::CallbackServerContext *ctx, cradle_op_t op)
  {
    memset (&req, 0, sizeof (req));
    req.call = this;
    req.op = op;

    const auto &metadata = ctx->client_metadata ();
    auto it = metadata.find (kClientInstance);
    if (it != metadata.end ())
      {
	std::string value (it->second.data (), it->second.size ());
	char *end = nullptr;

	errno = 0;
	unsigned long long n = strtoull (value.c_str (), &end, 10);
	if (errno == 0 && end != value.c_str () && *end == 0)
	  req.client = n;
      }
  }

  virtual ~Pending () = default;

  /* The main thread has answered. Called by the control thread. */
  virtual void Answered () = 0;

  /* VPP is stopping and the request was not executed. */
  virtual void Refused () = 0;

  cradle_req_t req;
};

grpc::Status
Unavailable ()
{
  return grpc::Status (grpc::StatusCode::UNAVAILABLE, "VPP is stopping");
}

/* One unary call. It lives from the handler of the RPC to OnDone(), also
   when the client cancels: the request is executed anyway and grpc++ drops
   the reply. */
class Call : public grpc::ServerUnaryReactor, public Pending
{
public:
  Call (Server *server, grpc::CallbackServerContext *ctx, cradle_op_t op)
      : Pending (ctx, op), server_ (server)
  {
  }

  /* Copies the reply of the main thread into the message of the RPC. Called
     by the control thread when status is OK. */
  virtual void
  FillReply ()
  {
  }

  void
  Answered () override
  {
    if (req.status != CRADLE_STATUS_OK)
      {
	Finish (grpc::Status (static_cast<grpc::StatusCode> (req.status), req.error));
	return;
      }

    try
      {
	FillReply ();
      }
    catch (...)
      {
	Finish (grpc::Status (grpc::StatusCode::INTERNAL, "cannot build the reply"));
	return;
      }

    Finish (grpc::Status::OK);
  }

  void
  Refused () override
  {
    Finish (Unavailable ());
  }

  void OnDone () override;
  void
  OnCancel () override
  {
  }

private:
  Server *server_;
};

class GetStatsCall final : public Call
{
public:
  GetStatsCall (Server *server, grpc::CallbackServerContext *ctx, cradle::v1::StatsReply *reply)
      : Call (server, ctx, CRADLE_OP_GET_STATS), reply_ (reply)
  {
  }

  void
  FillReply () override
  {
    for (uint32_t i = 0; i < req.get_stats.n_entries; i++)
      {
	cradle::v1::StatEntry *e = reply_->add_entries ();

	e->set_name (req.get_stats.entries[i].name);
	e->set_packets (req.get_stats.entries[i].packets);
      }
  }

private:
  cradle::v1::StatsReply *reply_;
};

class GetFibSummaryCall final : public Call
{
public:
  GetFibSummaryCall (Server *server, grpc::CallbackServerContext *ctx,
		     cradle::v1::FibSummary *reply)
      : Call (server, ctx, CRADLE_OP_GET_FIB_SUMMARY), reply_ (reply)
  {
  }

  void
  FillReply () override
  {
    /* the FIB is VPP's own, not one of the two the contract names */
    reply_->set_fib4_mode ("vpp");
    reply_->set_routes4 (req.get_fib_summary.routes4);
  }

private:
  cradle::v1::FibSummary *reply_;
};

class ResyncEndCall final : public Call
{
public:
  ResyncEndCall (Server *server, grpc::CallbackServerContext *ctx,
		 cradle::v1::ResyncEndReply *reply)
      : Call (server, ctx, CRADLE_OP_RESYNC_END), reply_ (reply)
  {
  }

  void
  FillReply () override
  {
    reply_->set_routes (req.resync_end.routes);
    reply_->set_nexthops (req.resync_end.nexthops);
    reply_->set_ports (req.resync_end.ports);
  }

private:
  cradle::v1::ResyncEndReply *reply_;
};

/* The calls whose requests point at what the call holds. */
class GroupCall final : public Call
{
public:
  using Call::Call;
  std::vector<uint32_t> members;
};

class RouteBatchCall final : public Call
{
public:
  using Call::Call;
  std::vector<cradle_route_t> routes;
};

class EsCall final : public Call
{
public:
  using Call::Call;
  std::vector<std::array<char, CRADLE_IFNAME_LEN> > ports;
};

class EsPeersCall final : public Call
{
public:
  using Call::Call;
  std::vector<cradle_ip_t> vteps;
};

class EsNhgCall final : public Call
{
public:
  using Call::Call;
  std::vector<cradle_l2_remote_addr_t> members;
};

/* Dump. The main thread fills in one part of the table at a time; the part
   is written entry by entry by the threads of grpc++, and then the request
   goes back to the main thread for the next one. So a table of any size
   costs the main thread one slice at a time, and memory for one part. */
class DumpCall final : public grpc::ServerWriteReactor<cradle::v1::DumpEntry>, public Pending
{
public:
  DumpCall (Server *server, grpc::CallbackServerContext *ctx)
      : Pending (ctx, CRADLE_OP_DUMP), server_ (server)
  {
  }

  void Answered () override;

  void
  Refused () override
  {
    Finish (Unavailable ());
  }

  void OnWriteDone (bool ok) override;
  void OnDone () override;
  void
  OnCancel () override
  {
  }

private:
  void WriteNext ();

  Server *server_;
  uint32_t next_ = 0; /* the entry of the part which is written next */
  cradle::v1::DumpEntry entry_;
};

/* WatchFdb. It is written in parts as a dump is, and has no last part: when
   a part is written the request goes back to the main thread, which keeps it
   until it has more to say. The call ends when the client goes. grpc++ says
   so here, while the main thread may hold the request: that is told with a
   flag, which it reads when it next looks, and it then answers the request
   with a status for the last time. So the main thread sees every end, and
   knows whether anybody watches. */
class WatchFdbCall final : public grpc::ServerWriteReactor<cradle::v1::FdbEvent>, public Pending
{
public:
  WatchFdbCall (Server *server, grpc::CallbackServerContext *ctx)
      : Pending (ctx, CRADLE_OP_WATCH_FDB), server_ (server)
  {
  }

  void Answered () override;

  void
  Refused () override
  {
    Finish (Unavailable ());
  }

  void OnWriteDone (bool ok) override;
  void OnDone () override;
  void
  OnCancel () override
  {
    cradle_req_cancel (&req);
  }

private:
  void WriteNext ();
  void GiveBack ();

  Server *server_;
  bool has_begun_ = false; /* the headers are sent */
  uint32_t next_ = 0;	   /* the event of the part which is written next */
  cradle::v1::FdbEvent event_;
};

/* WatchBfd, which is written and ends as WatchFdb. */
class WatchBfdCall final : public grpc::ServerWriteReactor<cradle::v1::BfdEvent>, public Pending
{
public:
  WatchBfdCall (Server *server, grpc::CallbackServerContext *ctx)
      : Pending (ctx, CRADLE_OP_WATCH_BFD), server_ (server)
  {
  }

  void Answered () override;

  void
  Refused () override
  {
    Finish (Unavailable ());
  }

  void OnWriteDone (bool ok) override;
  void OnDone () override;
  void
  OnCancel () override
  {
    cradle_req_cancel (&req);
  }

private:
  void WriteNext ();
  void GiveBack ();

  Server *server_;
  bool has_begun_ = false; /* the headers are sent */
  uint32_t next_ = 0;	   /* the event of the part which is written next */
  cradle::v1::BfdEvent event_;
};

/* The RPCs which are not overridden here answer UNIMPLEMENTED, that is what
   the generated base class does. */
class Service final : public Cradle::CallbackService
{
public:
  explicit Service (Server *server) : server_ (server) {}

  using Ctx = grpc::CallbackServerContext;
  using Unary = grpc::ServerUnaryReactor;
  using Empty = cradle::v1::Empty;

  Unary *GetStats (Ctx *, const cradle::v1::StatsRequest *, cradle::v1::StatsReply *) override;
  Unary *GetFibSummary (Ctx *, const cradle::v1::FibSummaryRequest *,
			cradle::v1::FibSummary *) override;
  Unary *SetPort (Ctx *, const cradle::v1::Port *, Empty *) override;
  Unary *DelPort (Ctx *, const cradle::v1::PortDel *, Empty *) override;
  Unary *SetNexthop (Ctx *, const cradle::v1::Nexthop *, Empty *) override;
  Unary *SetNexthopGroup (Ctx *, const cradle::v1::NexthopGroup *, Empty *) override;
  Unary *AddRoute4 (Ctx *, const cradle::v1::Route4 *, Empty *) override;
  Unary *AddRoute4Batch (Ctx *, const cradle::v1::Route4Batch *, Empty *) override;
  Unary *DelRoute4 (Ctx *, const cradle::v1::Route4Del *, Empty *) override;
  Unary *AddRoute6 (Ctx *, const cradle::v1::Route6 *, Empty *) override;
  Unary *DelRoute6 (Ctx *, const cradle::v1::Route6Del *, Empty *) override;
  Unary *SetNeighbor4 (Ctx *, const cradle::v1::Neighbor4 *, Empty *) override;
  Unary *SetNeighbor6 (Ctx *, const cradle::v1::Neighbor6 *, Empty *) override;
  Unary *AddIlm (Ctx *, const cradle::v1::Ilm *, Empty *) override;
  Unary *DelIlm (Ctx *, const cradle::v1::IlmDel *, Empty *) override;
  Unary *AddLocalSid (Ctx *, const cradle::v1::LocalSid *, Empty *) override;
  Unary *DelLocalSid (Ctx *, const cradle::v1::LocalSidDel *, Empty *) override;
  Unary *SetSrv6EncapSource (Ctx *, const cradle::v1::Srv6EncapSource *, Empty *) override;
  Unary *SetL2Domain (Ctx *, const cradle::v1::L2Domain *, Empty *) override;
  Unary *AddFdbLocal (Ctx *, const cradle::v1::FdbLocal *, Empty *) override;
  Unary *AddFdbRemote (Ctx *, const cradle::v1::FdbRemote *, Empty *) override;
  Unary *DelFdbRemote (Ctx *, const cradle::v1::FdbRemoteDel *, Empty *) override;
  Unary *FlushFdb (Ctx *, const cradle::v1::FdbFlush *, Empty *) override;
  Unary *SetVni (Ctx *, const cradle::v1::Vni *, Empty *) override;
  Unary *DelVni (Ctx *, const cradle::v1::VniDel *, Empty *) override;
  Unary *SetVtepSource (Ctx *, const cradle::v1::VtepSource *, Empty *) override;
  Unary *AddReplSlot (Ctx *, const cradle::v1::ReplSlot *, Empty *) override;
  Unary *DelReplSlot (Ctx *, const cradle::v1::ReplSlot *, Empty *) override;
  Unary *AddXconnect (Ctx *, const cradle::v1::Xconnect *, Empty *) override;
  Unary *DelXconnect (Ctx *, const cradle::v1::XconnectDel *, Empty *) override;
  Unary *SetEthernetSegment (Ctx *, const cradle::v1::EthernetSegment *, Empty *) override;
  Unary *DelEthernetSegment (Ctx *, const cradle::v1::EthernetSegmentDel *, Empty *) override;
  Unary *SetEsRole (Ctx *, const cradle::v1::EsRole *, Empty *) override;
  Unary *SetEsPeers (Ctx *, const cradle::v1::EsPeers *, Empty *) override;
  Unary *SetEsNhg (Ctx *, const cradle::v1::EsNhg *, Empty *) override;
  Unary *SetEtreeRole (Ctx *, const cradle::v1::EtreeRole *, Empty *) override;
  Unary *SetEtreeLeafLabel (Ctx *, const cradle::v1::EtreeLeafLabel *, Empty *) override;
  Unary *SetEtreeLeafArg (Ctx *, const cradle::v1::EtreeLeafArg *, Empty *) override;
  Unary *SetEtreeRemote (Ctx *, const cradle::v1::EtreeRemote *, Empty *) override;
  Unary *SetEtreeRootOnly (Ctx *, const cradle::v1::EtreeRootOnly *, Empty *) override;
  grpc::ServerWriteReactor<cradle::v1::FdbEvent> *
  WatchFdb (Ctx *, const cradle::v1::WatchFdbRequest *) override;
  Unary *SetReplSeg (Ctx *, const cradle::v1::ReplSeg *, Empty *) override;
  Unary *DelReplSeg (Ctx *, const cradle::v1::ReplSegDel *, Empty *) override;
  Unary *AddMirrorRoute (Ctx *, const cradle::v1::MirrorRoute *, Empty *) override;
  Unary *DelMirrorRoute (Ctx *, const cradle::v1::MirrorRouteDel *, Empty *) override;
  Unary *AddGtpPdr (Ctx *, const cradle::v1::GtpPdr *, Empty *) override;
  Unary *DelGtpPdr (Ctx *, const cradle::v1::GtpPdrDel *, Empty *) override;
  Unary *ArmBfdEcho (Ctx *, const cradle::v1::BfdEcho *, Empty *) override;
  Unary *DisarmBfdEcho (Ctx *, const cradle::v1::BfdKey *, Empty *) override;
  Unary *ArmBfdDetect (Ctx *, const cradle::v1::BfdDetect *, Empty *) override;
  Unary *DisarmBfdDetect (Ctx *, const cradle::v1::BfdKey *, Empty *) override;
  grpc::ServerWriteReactor<cradle::v1::BfdEvent> *
  WatchBfd (Ctx *, const cradle::v1::WatchBfdRequest *) override;
  grpc::ServerWriteReactor<cradle::v1::DumpEntry> *Dump (Ctx *,
							 const cradle::v1::DumpRequest *) override;
  Unary *GetCapabilities (Ctx *, const cradle::v1::CapabilitiesRequest *,
			  cradle::v1::Capabilities *) override;
  Unary *ResyncBegin (Ctx *, const cradle::v1::ResyncBeginRequest *, Empty *) override;
  Unary *ResyncEnd (Ctx *, const cradle::v1::ResyncEndRequest *,
		    cradle::v1::ResyncEndReply *) override;

private:
  /* Answers a call whose arguments cannot be read, without the main
     thread. */
  Unary *Reject (Ctx *ctx, const std::string &what);

  template <typename Neighbor> Unary *SetNeighbor (Ctx *ctx, const Neighbor *request, bool is_ip6);
  Unary *ReplSlot (Ctx *ctx, const cradle::v1::ReplSlot *request, cradle_op_t op);

  Server *server_;
};

class Server
{
public:
  Server (cradle_bridge_t *bridge, const cradle_server_config_t *c)
      : bridge_ (bridge), path_ (c->socket_path), mode_ (c->socket_mode),
	cpus_ (c->cpus, c->cpus + c->n_cpus), version_ (c->version ? c->version : ""),
	instance_ (c->instance)
  {
  }

  /* what GetCapabilities answers */
  const std::string &
  version () const
  {
    return version_;
  }

  uint64_t
  instance () const
  {
    return instance_;
  }

  int
  StartThread ()
  {
    return pthread_create (&thread_, nullptr, ThreadMain, this);
  }

  void
  StopThread ()
  {
    stop_.store (true);
    cradle_queue_wake (&bridge_->replies);
    pthread_join (thread_, nullptr);
  }

  /* Called by the handler of an RPC, on a thread of grpc++. */
  void
  Submit (Pending *p)
  {
    in_flight_.fetch_add (1);

    /* A call which reads accepting_ before Stop() clears it is still pushed:
       Stop() takes from requests until nothing is in flight. */
    if (accepting_.load ())
      {
	cradle_counter_inc (&bridge_->n_calls);
	cradle_queue_push (&bridge_->requests, &p->req);
      }
    else
      {
	cradle_counter_inc (&bridge_->n_refused);
	p->Refused ();
      }
  }

  void
  Done ()
  {
    in_flight_.fetch_sub (1);
  }

  void
  Invalid ()
  {
    cradle_counter_inc (&bridge_->n_invalid);
  }

  /* A dump whose part is being written is in neither queue, it belongs to
     the threads of grpc++ until it goes back to the main thread or ends.
     Stop() must not wait for it, it ends when the server shuts down; and it
     must not be queued once Stop() no longer takes from requests. */
  void
  WriterBegin ()
  {
    writing_.fetch_add (1);
  }

  void
  WriterEnd ()
  {
    std::lock_guard<std::mutex> guard (stop_lock_);

    writing_.fetch_sub (1);
  }

  /* false if VPP is stopping: the request is not queued */
  bool
  WriterResubmit (Pending *p)
  {
    std::lock_guard<std::mutex> guard (stop_lock_);

    writing_.fetch_sub (1);
    if (!accepting_.load ())
      return false;

    cradle_queue_push (&bridge_->requests, &p->req);
    return true;
  }

private:
  static void *
  ThreadMain (void *arg)
  {
    /* no exception leaves the thread */
    try
      {
	static_cast<Server *> (arg)->Run ();
      }
    catch (...)
      {
      }
    return nullptr;
  }

  void Run ();
  bool Listen (std::string *error);
  void Stop ();
  void Complete (cradle_req_t *list);
  void Refuse (cradle_req_t *list);

  cradle_bridge_t *bridge_;
  std::string path_;
  mode_t mode_;
  pthread_t thread_{};
  std::vector<uint32_t> cpus_;
  std::string version_;
  uint64_t instance_;
  std::atomic<bool> stop_{ false };
  std::atomic<bool> accepting_{ true };
  std::atomic<long> in_flight_{ 0 };
  std::atomic<long> writing_{ 0 };
  std::mutex stop_lock_; /* accepting_ against the dumps which are written */
  std::unique_ptr<Service> service_;
  std::unique_ptr<grpc::Server> server_;
};

void
Call::OnDone ()
{
  Server *server = server_;

  cradle_req_free_reply (&req);
  delete this;
  server->Done ();
}

/*
 * The arguments of the contract are strings. They are read here, so that
 * the main thread gets binary and never fails on a string.
 */

bool
ParseAddr (const std::string &s, bool is_ip6, cradle_ip_t *ip)
{
  memset (ip, 0, sizeof (*ip));
  ip->is_ip6 = is_ip6;
  return inet_pton (is_ip6 ? AF_INET6 : AF_INET, s.c_str (), ip->addr) == 1;
}

/* "address/length", the bits beyond the length are cleared */
bool
ParsePrefix (const std::string &s, bool is_ip6, cradle_ip_t *ip)
{
  size_t slash = s.rfind ('/');
  unsigned len = 0;

  if (slash == std::string::npos || slash + 1 == s.size () || s.size () - slash > 4)
    return false;

  for (size_t i = slash + 1; i < s.size (); i++)
    {
      if (s[i] < '0' || s[i] > '9')
	return false;
      len = 10 * len + (s[i] - '0');
    }

  if (len > (is_ip6 ? 128u : 32u) || !ParseAddr (s.substr (0, slash), is_ip6, ip))
    return false;

  ip->len = len;
  for (unsigned i = 0; i < sizeof (ip->addr); i++)
    {
      if (8 * i >= len)
	ip->addr[i] = 0;
      else if (len - 8 * i < 8)
	ip->addr[i] &= 0xff << (8 - (len - 8 * i));
    }

  return true;
}

bool
ParseMac (const std::string &s, uint8_t *mac)
{
  unsigned b[6];
  char rest;

  if (sscanf (s.c_str (), "%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5],
	      &rest) != 6)
    return false;

  for (int i = 0; i < 6; i++)
    mac[i] = b[i];
  return true;
}

std::string
FormatMac (const uint8_t *mac)
{
  char buf[18];

  snprintf (buf, sizeof (buf), "%02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3],
	    mac[4], mac[5]);
  return buf;
}

/* an address of either family */
bool
ParseAnyAddr (const std::string &s, cradle_ip_t *ip)
{
  return ParseAddr (s, s.find (':') != std::string::npos, ip);
}

/* Where an address of a bridge domain is, or where a slot floods to: the
   contract has a field for each kind of remote, and one of them is set. */
bool
ParseRemote (const std::string &sid, const std::string &vtep, const std::string &pe, uint32_t label,
	     cradle_l2_remote_addr_t *ra, std::string *error)
{
  const std::string *addr = &vtep;

  memset (ra, 0, sizeof (*ra));

  if (sid.empty () + vtep.empty () + pe.empty () != 2)
    {
      *error = "one of remote_sid, remote_vtep and remote_pe names the remote";
      return false;
    }

  ra->kind = CRADLE_L2_REMOTE_VTEP;
  if (!sid.empty ())
    {
      ra->kind = CRADLE_L2_REMOTE_SID;
      addr = &sid;
    }
  else if (!pe.empty ())
    {
      ra->kind = CRADLE_L2_REMOTE_PE;
      ra->label = label;
      addr = &pe;
    }

  if (!ParseAnyAddr (*addr, &ra->addr))
    {
      *error = "remote '" + *addr + "' is not an address";
      return false;
    }

  return true;
}

/* The identifier of an Ethernet segment: ten bytes, in hexadecimal, with
   colons between them. */
bool
ParseEsi (const std::string &s, uint8_t *esi)
{
  unsigned b[CRADLE_ESI_LEN];
  char rest;

  if (sscanf (s.c_str (), "%2x:%2x:%2x:%2x:%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2], &b[3],
	      &b[4], &b[5], &b[6], &b[7], &b[8], &b[9], &rest) != CRADLE_ESI_LEN)
    return false;

  for (int i = 0; i < CRADLE_ESI_LEN; i++)
    esi[i] = b[i];
  return true;
}

std::string
BadEsi (const std::string &esi)
{
  return "ESI '" + esi + "' is not the identifier of an Ethernet segment";
}

/* false if the name is longer than a name of Linux can be */
bool
CopyName (const std::string &s, char *name)
{
  if (s.size () >= CRADLE_IFNAME_LEN || s.find ('\0') != std::string::npos)
    return false;

  memcpy (name, s.c_str (), s.size () + 1);
  return true;
}

std::string
FormatAddr (const cradle_ip_t &ip)
{
  char buf[INET6_ADDRSTRLEN] = "";

  inet_ntop (ip.is_ip6 ? AF_INET6 : AF_INET, ip.addr, buf, sizeof (buf));
  return buf;
}

grpc::ServerUnaryReactor *
Service::Reject (Ctx *ctx, const std::string &what)
{
  grpc::ServerUnaryReactor *reactor = ctx->DefaultReactor ();

  server_->Invalid ();
  reactor->Finish (grpc::Status (grpc::StatusCode::INVALID_ARGUMENT, what));
  return reactor;
}

grpc::ServerUnaryReactor *
Service::GetStats (Ctx *ctx, const cradle::v1::StatsRequest *, cradle::v1::StatsReply *reply)
{
  Call *c = new GetStatsCall (server_, ctx, reply);

  server_->Submit (c);
  return c;
}

/* What the engine is does not change while it runs, so this is answered
   here. It says nothing of the main thread: GetStats is the call to probe
   that with. */
grpc::ServerUnaryReactor *
Service::GetCapabilities (Ctx *ctx, const cradle::v1::CapabilitiesRequest *,
			  cradle::v1::Capabilities *reply)
{
  grpc::ServerUnaryReactor *reactor = ctx->DefaultReactor ();

  reply->set_engine ("vpp");
  reply->set_version (server_->version ());
  reply->set_instance (server_->instance ());
  reply->add_features ("resync");

  reactor->Finish (grpc::Status::OK);
  return reactor;
}

grpc::ServerUnaryReactor *
Service::ResyncBegin (Ctx *ctx, const cradle::v1::ResyncBeginRequest *, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_RESYNC_BEGIN);

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::ResyncEnd (Ctx *ctx, const cradle::v1::ResyncEndRequest *,
		    cradle::v1::ResyncEndReply *reply)
{
  Call *c = new ResyncEndCall (server_, ctx, reply);

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::GetFibSummary (Ctx *ctx, const cradle::v1::FibSummaryRequest *,
			cradle::v1::FibSummary *reply)
{
  Call *c = new GetFibSummaryCall (server_, ctx, reply);

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::SetPort (Ctx *ctx, const cradle::v1::Port *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_PORT));

  if (!CopyName (request->name (), c->req.set_port.name))
    return Reject (ctx, "port '" + request->name () + "': not the name of an interface");

  c->req.set_port.l3 = request->l3 ();
  c->req.set_port.vlan = request->vlan ();
  c->req.set_port.vrf_id = request->vrf_id ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelPort (Ctx *ctx, const cradle::v1::PortDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_PORT));

  if (!CopyName (request->name (), c->req.del_port.name))
    return Reject (ctx, "port '" + request->name () + "': not the name of an interface");

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetNexthop (Ctx *ctx, const cradle::v1::Nexthop *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_NEXTHOP));
  auto &nh = c->req.set_nexthop;
  std::string id = "nexthop " + std::to_string (request->id ());

  nh.id = request->id ();
  nh.is_ip6 = request->v6 ();
  nh.oif_index = request->oif_index ();
  nh.backup_id = request->backup_id ();

  if (!request->gateway ().empty ())
    {
      if (!ParseAddr (request->gateway (), nh.is_ip6, &nh.gateway))
	return Reject (ctx, id + ": gateway '" + request->gateway () + "' is not an IPv" +
			      (nh.is_ip6 ? "6" : "4") + " address");
      nh.has_gateway = 1;
    }

  if (!CopyName (request->oif (), nh.oif))
    return Reject (ctx, id + ": oif '" + request->oif () + "' is not the name of an interface");

  if (request->labels_size () > CRADLE_MAX_LABELS)
    return Reject (ctx, id + ": " + std::to_string (request->labels_size ()) + " labels, " +
			  std::to_string (CRADLE_MAX_LABELS) + " is the most");
  for (uint32_t label : request->labels ())
    {
      if (label > CRADLE_LABEL_MAX)
	return Reject (ctx, id + ": " + std::to_string (label) + " is not a label of 20 bits");
      nh.labels[nh.n_labels++] = label;
    }
  nh.is_pipe = request->mpls_pipe_ttl ();

  if (request->segs_size () > CRADLE_MAX_SEGS)
    return Reject (ctx, id + ": " + std::to_string (request->segs_size ()) + " segments, " +
			  std::to_string (CRADLE_MAX_SEGS) + " is the most");
  for (const std::string &seg : request->segs ())
    {
      cradle_ip_t ip;

      if (!ParseAddr (seg, true, &ip))
	return Reject (ctx, id + ": segment '" + seg + "' is not an IPv6 address");
      memcpy (nh.segs[nh.n_segs++], ip.addr, sizeof (ip.addr));
    }
  if (request->encap_mode () > 255)
    return Reject (ctx, id + ": " + std::to_string (request->encap_mode ()) +
			  " is not a way to put segments on");
  nh.srv6_mode = request->encap_mode ();

  if (!request->gtp_dst ().empty ())
    {
      if (nh.n_labels || nh.n_segs)
	return Reject (ctx, id + ": a GTP-U tunnel, and labels or segments");
      if (!ParseAnyAddr (request->gtp_dst (), &nh.gtp_dst))
	return Reject (ctx, id + ": gtp_dst '" + request->gtp_dst () + "' is not an address");
      if (!ParseAddr (request->gtp_src (), nh.gtp_dst.is_ip6, &nh.gtp_src))
	return Reject (ctx, id + ": gtp_src '" + request->gtp_src () + "' is not an IPv" +
			      (nh.gtp_dst.is_ip6 ? "6" : "4") + " address, as gtp_dst is");
      if (nh.has_gateway && nh.is_ip6 != nh.gtp_dst.is_ip6)
	return Reject (ctx, id + ": the gateway of a GTP-U tunnel is not of the family of gtp_dst");
      nh.gtp_teid = request->gtp_teid ();
      nh.has_gtp = 1;
    }
  if (!request->vxlan_vtep ().empty ())
    {
      if (nh.n_labels || nh.n_segs || nh.has_gtp)
	return Reject (ctx, id + ": a VXLAN tunnel, and labels, segments or another tunnel");
      if (!ParseAnyAddr (request->vxlan_vtep (), &nh.vxlan_vtep))
	return Reject (ctx, id + ": '" + request->vxlan_vtep () + "' is not the address of a VTEP");
      if (request->vxlan_l3vni () == 0 || request->vxlan_l3vni () > 0xffffff)
	return Reject (ctx, id + ": " + std::to_string (request->vxlan_l3vni ()) + " is not a VNI");
      if (!ParseMac (request->vxlan_rmac (), nh.vxlan_rmac) || (nh.vxlan_rmac[0] & 1))
	return Reject (ctx, id + ": '" + request->vxlan_rmac () +
			      "' is not the address of the router at the VTEP");
      nh.vxlan_vni = request->vxlan_l3vni ();
      nh.has_vxlan = 1;
    }

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetNexthopGroup (Ctx *ctx, const cradle::v1::NexthopGroup *request, Empty *)
{
  GroupCall *c = new GroupCall (server_, ctx, CRADLE_OP_SET_NEXTHOP_GROUP);

  c->members.assign (request->members ().begin (), request->members ().end ());
  c->req.set_nexthop_group.id = request->id ();
  c->req.set_nexthop_group.members = c->members.data ();
  c->req.set_nexthop_group.n_members = c->members.size ();

  server_->Submit (c);
  return c;
}

template <typename Route>
bool
ReadRoute (const Route &request, bool is_ip6, cradle_route_t *route)
{
  if (!ParsePrefix (request.prefix (), is_ip6, &route->prefix))
    return false;

  route->nexthop_id = request.nexthop_id ();
  route->flags = request.flags ();
  route->table_id = request.vrf_table_id ();
  return true;
}

std::string
BadPrefix (const std::string &prefix, bool is_ip6)
{
  return "'" + prefix + "' is not an IPv" + (is_ip6 ? "6" : "4") + " prefix";
}

grpc::ServerUnaryReactor *
Service::AddRoute4 (Ctx *ctx, const cradle::v1::Route4 *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_ROUTE));

  if (!ReadRoute (*request, false, &c->req.add_route))
    return Reject (ctx, BadPrefix (request->prefix (), false));

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::AddRoute6 (Ctx *ctx, const cradle::v1::Route6 *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_ROUTE));

  if (!ReadRoute (*request, true, &c->req.add_route))
    return Reject (ctx, BadPrefix (request->prefix (), true));

  server_->Submit (c.get ());
  return c.release ();
}

/* A batch with a prefix which cannot be read is refused as a whole: nothing
   of it has reached the main thread. */
grpc::ServerUnaryReactor *
Service::AddRoute4Batch (Ctx *ctx, const cradle::v1::Route4Batch *request, Empty *)
{
  std::unique_ptr<RouteBatchCall> c (new RouteBatchCall (server_, ctx, CRADLE_OP_ADD_ROUTE_BATCH));

  c->routes.resize (request->routes_size ());
  for (int i = 0; i < request->routes_size (); i++)
    if (!ReadRoute (request->routes (i), false, &c->routes[i]))
      return Reject (ctx, BadPrefix (request->routes (i).prefix (), false));

  c->req.add_route_batch.routes = c->routes.data ();
  c->req.add_route_batch.n_routes = c->routes.size ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelRoute4 (Ctx *ctx, const cradle::v1::Route4Del *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_ROUTE));

  if (!ParsePrefix (request->prefix (), false, &c->req.del_route.prefix))
    return Reject (ctx, BadPrefix (request->prefix (), false));
  c->req.del_route.table_id = request->vrf_table_id ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelRoute6 (Ctx *ctx, const cradle::v1::Route6Del *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_ROUTE));

  if (!ParsePrefix (request->prefix (), true, &c->req.del_route.prefix))
    return Reject (ctx, BadPrefix (request->prefix (), true));
  c->req.del_route.table_id = request->vrf_table_id ();

  server_->Submit (c.get ());
  return c.release ();
}

template <typename Neighbor>
grpc::ServerUnaryReactor *
Service::SetNeighbor (Ctx *ctx, const Neighbor *request, bool is_ip6)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_NEIGHBOR));
  auto &n = c->req.set_neighbor;

  if (!ParseAddr (request->ip (), is_ip6, &n.ip))
    return Reject (ctx, "neighbor '" + request->ip () + "' is not an IPv" + (is_ip6 ? "6" : "4") +
			  " address");
  if (!ParseMac (request->mac (), n.mac))
    return Reject (ctx, "neighbor " + request->ip () + ": '" + request->mac () +
			  "' is not a MAC address");
  if (!CopyName (request->oif (), n.oif))
    return Reject (ctx, "neighbor " + request->ip () + ": oif '" + request->oif () +
			  "' is not the name of an interface");
  n.oif_index = request->oif_index ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetNeighbor4 (Ctx *ctx, const cradle::v1::Neighbor4 *request, Empty *)
{
  return SetNeighbor (ctx, request, false);
}

grpc::ServerUnaryReactor *
Service::SetNeighbor6 (Ctx *ctx, const cradle::v1::Neighbor6 *request, Empty *)
{
  return SetNeighbor (ctx, request, true);
}

grpc::ServerUnaryReactor *
Service::AddIlm (Ctx *ctx, const cradle::v1::Ilm *request, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_ADD_ILM);

  c->req.add_ilm.label = request->in_label ();
  c->req.add_ilm.nexthop_id = request->nexthop_id ();
  c->req.add_ilm.action = request->action ();
  c->req.add_ilm.table_id = request->vrf_table_id ();
  c->req.add_ilm.is_uniform = request->ttl_uniform ();

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::DelIlm (Ctx *ctx, const cradle::v1::IlmDel *request, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_DEL_ILM);

  c->req.del_ilm.label = request->in_label ();

  server_->Submit (c);
  return c;
}

/* "address", with the length beside it: the bits beyond the length are
   cleared, and no length is that of an address */
static bool
ParseSid (const std::string &s, uint32_t len, cradle_ip_t *ip)
{
  if (len == 0)
    len = 128;
  return len <= 128 && ParsePrefix (s + "/" + std::to_string (len), true, ip);
}

static std::string
BadSid (const std::string &sid, uint32_t len)
{
  return "SID '" + sid + "' with a length of " + std::to_string (len) + " is not an IPv6 prefix";
}

grpc::ServerUnaryReactor *
Service::AddLocalSid (Ctx *ctx, const cradle::v1::LocalSid *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_LOCAL_SID));
  auto &sid = c->req.add_local_sid;

  if (!ParseSid (request->sid (), request->prefix_len (), &sid.sid))
    return Reject (ctx, BadSid (request->sid (), request->prefix_len ()));

  if (!request->nh6 ().empty ())
    {
      if (!ParseAddr (request->nh6 (), true, &sid.nh6))
	return Reject (ctx, "SID " + request->sid () + ": nh6 '" + request->nh6 () +
			      "' is not an IPv6 address");
      sid.has_nh6 = 1;
    }

  if (request->lb_bits () > 128 || request->ln_bits () > 128 || request->fun_bits () > 128 ||
      request->arg_bits () > 128)
    return Reject (ctx, "SID " + request->sid () + ": a part of it is longer than an address");

  sid.behavior = request->behavior ();
  sid.flavors = request->flavors ();
  sid.table_id = request->vrf_table_id ();
  sid.oif_index = request->oif ();
  sid.nexthop_id = request->nexthop_id ();
  sid.lb_bits = request->lb_bits ();
  sid.ln_bits = request->ln_bits ();
  sid.fun_bits = request->fun_bits ();
  sid.arg_bits = request->arg_bits ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelLocalSid (Ctx *ctx, const cradle::v1::LocalSidDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_LOCAL_SID));

  if (!ParseSid (request->sid (), request->prefix_len (), &c->req.del_local_sid.sid))
    return Reject (ctx, BadSid (request->sid (), request->prefix_len ()));

  server_->Submit (c.get ());
  return c.release ();
}

/* No address is the unspecified one: the engine has none of its own then. */
grpc::ServerUnaryReactor *
Service::SetSrv6EncapSource (Ctx *ctx, const cradle::v1::Srv6EncapSource *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_SRV6_ENCAP_SOURCE));
  cradle_ip_t *addr = &c->req.set_srv6_encap_source.addr;

  if (request->addr ().empty ())
    {
      memset (addr, 0, sizeof (*addr));
      addr->is_ip6 = 1;
    }
  else if (!ParseAddr (request->addr (), true, addr))
    return Reject (ctx, "source '" + request->addr () + "' is not an IPv6 address");

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetL2Domain (Ctx *ctx, const cradle::v1::L2Domain *request, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_SET_L2_DOMAIN);

  c->req.set_l2_domain.bd = request->vlan ();
  c->req.set_l2_domain.n_members = request->members_size ();

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::AddFdbLocal (Ctx *ctx, const cradle::v1::FdbLocal *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_FDB_LOCAL));

  if (!ParseMac (request->mac (), c->req.add_fdb_local.mac))
    return Reject (ctx, "MAC '" + request->mac () + "' is not an Ethernet address");
  if (request->port ().empty () || !CopyName (request->port (), c->req.add_fdb_local.port))
    return Reject (ctx, "port '" + request->port () + "': not the name of an interface");

  c->req.add_fdb_local.bd = request->bd ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::AddFdbRemote (Ctx *ctx, const cradle::v1::FdbRemote *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_FDB_REMOTE));
  cradle_l2_remote_addr_t *ra = &c->req.add_fdb_remote.remote;
  std::string error;

  if (!ParseMac (request->mac (), c->req.add_fdb_remote.mac))
    return Reject (ctx, "MAC '" + request->mac () + "' is not an Ethernet address");

  /* Behind a segment, an address is behind the routers which SetEsNhg names
     for it, and the remote of the call says nothing. */
  if (!request->esi ().empty ())
    {
      memset (ra, 0, sizeof (*ra));
      ra->kind = CRADLE_L2_REMOTE_ES;
      if (!ParseEsi (request->esi (), ra->esi))
	return Reject (ctx, BadEsi (request->esi ()));
    }
  else if (!ParseRemote (request->remote_sid (), request->remote_vtep (), request->remote_pe (),
			 request->remote_label (), ra, &error))
    return Reject (ctx, error);

  c->req.add_fdb_remote.bd = request->bd ();
  ra->is_leaf = request->etree_leaf ();
  if (request->nexthop_id () && ra->kind != CRADLE_L2_REMOTE_ES)
    ra->asks |= CRADLE_L2_ASKS_NEXTHOP;

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelFdbRemote (Ctx *ctx, const cradle::v1::FdbRemoteDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_FDB_REMOTE));

  if (!ParseMac (request->mac (), c->req.del_fdb_remote.mac))
    return Reject (ctx, "MAC '" + request->mac () + "' is not an Ethernet address");

  c->req.del_fdb_remote.bd = request->bd ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::FlushFdb (Ctx *ctx, const cradle::v1::FdbFlush *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_FLUSH_FDB));

  if (!CopyName (request->port (), c->req.flush_fdb.port))
    return Reject (ctx, "port '" + request->port () + "': not the name of an interface");

  c->req.flush_fdb.bd = request->vlan ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetVni (Ctx *ctx, const cradle::v1::Vni *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_VNI));

  c->req.set_vni.vni = request->vni ();
  c->req.set_vni.bd = request->vlan ();
  c->req.set_vni.is_l3 = request->l3 ();
  c->req.set_vni.table_id = request->vrf ();
  if (!request->rmac ().empty () && !ParseMac (request->rmac (), c->req.set_vni.rmac))
    return Reject (ctx, "MAC '" + request->rmac () + "' is not an Ethernet address");

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelVni (Ctx *ctx, const cradle::v1::VniDel *request, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_DEL_VNI);

  c->req.del_vni.vni = request->vni ();

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::SetVtepSource (Ctx *ctx, const cradle::v1::VtepSource *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_VTEP_SOURCE));

  if (!ParseAnyAddr (request->addr (), &c->req.set_vtep_source.addr))
    return Reject (ctx, "source '" + request->addr () + "' is not an address");

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::ReplSlot (Ctx *ctx, const cradle::v1::ReplSlot *request, cradle_op_t op)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, op));
  cradle_l2_remote_addr_t *ra = &c->req.repl_slot.remote;
  std::string error;

  if (!ParseRemote (request->remote_sid (), request->remote_vtep (), request->remote_pe (),
		    request->remote_label (), ra, &error))
    return Reject (ctx, error);

  c->req.repl_slot.bd = request->bd ();
  if (!request->esi ().empty ())
    {
      if (!ParseEsi (request->esi (), ra->esi))
	return Reject (ctx, BadEsi (request->esi ()));
      ra->has_esi = 1;
      ra->label2 = request->esi_label ();
    }
  else if (request->esi_label ())
    return Reject (ctx, "esi_label is the label of a segment, and esi names none");
  if (request->etree_leaf_label ())
    {
      /* the label of the leaves is in the place of the one of a segment */
      if (ra->has_esi)
	return Reject (ctx, "a slot is for a segment or for the leaves, not for both");
      ra->has_leaf = 1;
      ra->label2 = request->etree_leaf_label ();
    }
  if (!request->etree_leaf_sid ().empty ())
    {
      /* A slot is deleted with any word here: the leaves have one to a
	 SID. */
      bool is_sid = ParseAnyAddr (request->etree_leaf_sid (), &ra->leaf_sid);

      if (ra->has_esi || ra->has_leaf)
	return Reject (ctx, "a slot is for a segment or for the leaves, and for those by one way");
      if (ra->kind != CRADLE_L2_REMOTE_SID)
	return Reject (ctx, "etree_leaf_sid is of a slot to a SID");
      if (op == CRADLE_OP_ADD_REPL_SLOT && (!is_sid || !ra->leaf_sid.is_ip6))
	return Reject (ctx, "etree_leaf_sid '" + request->etree_leaf_sid () + "' is not a SID");
      ra->has_leaf = 1;
    }

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::AddReplSlot (Ctx *ctx, const cradle::v1::ReplSlot *request, Empty *)
{
  return ReplSlot (ctx, request, CRADLE_OP_ADD_REPL_SLOT);
}

grpc::ServerUnaryReactor *
Service::DelReplSlot (Ctx *ctx, const cradle::v1::ReplSlot *request, Empty *)
{
  return ReplSlot (ctx, request, CRADLE_OP_DEL_REPL_SLOT);
}

/* The port is named, or is the interface of Linux with the index. */
grpc::ServerUnaryReactor *
Service::AddXconnect (Ctx *ctx, const cradle::v1::Xconnect *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_XCONNECT));
  std::string error;

  if (!CopyName (request->port (), c->req.add_xconnect.port) ||
      (request->port ().empty () && request->port_index () == 0))
    return Reject (ctx, "port '" + request->port () + "': not the name of an interface");
  if (!ParseRemote (request->remote_sid (), request->remote_vtep (), request->remote_pe (),
		    request->remote_label (), &c->req.add_xconnect.remote, &error))
    return Reject (ctx, error);
  if ((request->local_vni () != 0) + (request->local_label () != 0) +
	!request->local_sid ().empty () >
      1)
    return Reject (ctx, "at most one of local_sid, local_vni and local_label is what comes back");

  c->req.add_xconnect.port_index = request->port_index ();
  c->req.add_xconnect.remote_vni = request->remote_vni ();
  c->req.add_xconnect.local_vni = request->local_vni ();
  c->req.add_xconnect.local_label = request->local_label ();
  c->req.add_xconnect.vid = request->vid ();
  if (!request->local_sid ().empty ())
    {
      cradle_ip_t *sid = &c->req.add_xconnect.local_sid;

      if (c->req.add_xconnect.remote.kind != CRADLE_L2_REMOTE_SID)
	return Reject (ctx, "local_sid is of a cross-connect to a SID");
      if (!ParseAnyAddr (request->local_sid (), sid) || !sid->is_ip6)
	return Reject (ctx, "local_sid '" + request->local_sid () + "' is not a SID");
      c->req.add_xconnect.has_local_sid = 1;
    }

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelXconnect (Ctx *ctx, const cradle::v1::XconnectDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_XCONNECT));

  if (!CopyName (request->port (), c->req.del_xconnect.port) ||
      (request->port ().empty () && request->port_index () == 0))
    return Reject (ctx, "port '" + request->port () + "': not the name of an interface");

  c->req.del_xconnect.port_index = request->port_index ();
  c->req.del_xconnect.vid = request->vid ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEthernetSegment (Ctx *ctx, const cradle::v1::EthernetSegment *request, Empty *)
{
  std::unique_ptr<EsCall> c (new EsCall (server_, ctx, CRADLE_OP_SET_ES));

  if (!ParseEsi (request->esi (), c->req.set_es.esi))
    return Reject (ctx, BadEsi (request->esi ()));
  if (request->esi_label () > CRADLE_LABEL_MAX)
    return Reject (ctx, "esi_label " + std::to_string (request->esi_label ()) +
			  " is not a label of 20 bits");

  c->ports.resize (request->ports_size ());
  for (int i = 0; i < request->ports_size (); i++)
    if (request->ports (i).empty () || !CopyName (request->ports (i), c->ports[i].data ()))
      return Reject (ctx, "port '" + request->ports (i) + "': not the name of an interface");

  c->req.set_es.esi_label = request->esi_label ();
  c->req.set_es.ports = reinterpret_cast<const char (*)[CRADLE_IFNAME_LEN]> (c->ports.data ());
  c->req.set_es.n_ports = c->ports.size ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelEthernetSegment (Ctx *ctx, const cradle::v1::EthernetSegmentDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_ES));

  if (!ParseEsi (request->esi (), c->req.del_es.esi))
    return Reject (ctx, BadEsi (request->esi ()));

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEsRole (Ctx *ctx, const cradle::v1::EsRole *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_ES_ROLE));

  if (!ParseEsi (request->esi (), c->req.set_es_role.esi))
    return Reject (ctx, BadEsi (request->esi ()));

  c->req.set_es_role.bd = request->bd ();
  c->req.set_es_role.is_df = request->df ();
  c->req.set_es_role.is_single_active = request->single_active ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEsPeers (Ctx *ctx, const cradle::v1::EsPeers *request, Empty *)
{
  std::unique_ptr<EsPeersCall> c (new EsPeersCall (server_, ctx, CRADLE_OP_SET_ES_PEERS));

  if (!ParseEsi (request->esi (), c->req.set_es_peers.esi))
    return Reject (ctx, BadEsi (request->esi ()));

  c->vteps.resize (request->vteps_size ());
  for (int i = 0; i < request->vteps_size (); i++)
    if (!ParseAnyAddr (request->vteps (i), &c->vteps[i]))
      return Reject (ctx, "peer '" + request->vteps (i) + "' is not an address");

  c->req.set_es_peers.vteps = c->vteps.data ();
  c->req.set_es_peers.n_vteps = c->vteps.size ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEtreeRole (Ctx *ctx, const cradle::v1::EtreeRole *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_ETREE_ROLE));

  if (!CopyName (request->port (), c->req.set_etree_role.port) || request->port ().empty ())
    return Reject (ctx, "port '" + request->port () + "': not the name of an interface");

  c->req.set_etree_role.is_leaf = request->leaf ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEtreeLeafLabel (Ctx *ctx, const cradle::v1::EtreeLeafLabel *request, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_SET_ETREE_LEAF_LABEL);

  c->req.set_etree_leaf_label.label = request->label ();

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::SetEtreeLeafArg (Ctx *ctx, const cradle::v1::EtreeLeafArg *request, Empty *)
{
  Call *c = new Call (server_, ctx, CRADLE_OP_SET_ETREE_LEAF_ARG);

  c->req.set_etree_leaf_arg.arg = request->arg ();

  server_->Submit (c);
  return c;
}

grpc::ServerUnaryReactor *
Service::SetEtreeRemote (Ctx *ctx, const cradle::v1::EtreeRemote *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_ETREE_REMOTE));

  if (!ParseAnyAddr (request->remote (), &c->req.set_etree_remote.addr))
    return Reject (ctx, "remote '" + request->remote () + "' is not an address");

  c->req.set_etree_remote.bd = request->bd ();
  c->req.set_etree_remote.is_leaf_only = request->leaf_only ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEtreeRootOnly (Ctx *ctx, const cradle::v1::EtreeRootOnly *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_ETREE_ROOT_ONLY));

  if (!ParseAnyAddr (request->remote (), &c->req.set_etree_root_only.addr))
    return Reject (ctx, "remote '" + request->remote () + "' is not an address");

  c->req.set_etree_root_only.label = request->label ();
  c->req.set_etree_root_only.is_root_only = request->root_only ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::SetEsNhg (Ctx *ctx, const cradle::v1::EsNhg *request, Empty *)
{
  std::unique_ptr<EsNhgCall> c (new EsNhgCall (server_, ctx, CRADLE_OP_SET_ES_NHG));
  std::string error;

  if (!ParseEsi (request->esi (), c->req.set_es_nhg.esi))
    return Reject (ctx, BadEsi (request->esi ()));

  c->members.resize (request->members_size ());
  for (int i = 0; i < request->members_size (); i++)
    {
      const cradle::v1::EsNhgMember &m = request->members (i);

      if (!ParseRemote (m.remote_sid (), m.remote_vtep (), m.remote_pe (), m.remote_label (),
			&c->members[i], &error))
	return Reject (ctx, error);
    }

  c->req.set_es_nhg.bd = request->bd ();
  c->req.set_es_nhg.is_single_active = request->single_active ();
  c->req.set_es_nhg.members = c->members.data ();
  c->req.set_es_nhg.n_members = c->members.size ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerWriteReactor<cradle::v1::FdbEvent> *
Service::WatchFdb (Ctx *ctx, const cradle::v1::WatchFdbRequest *)
{
  WatchFdbCall *c = new WatchFdbCall (server_, ctx);

  server_->Submit (c);
  return c;
}

/* Nothing of the call may be touched after Finish(): OnDone() deletes it, on
   another thread. */
void
WatchFdbCall::Answered ()
{
  if (req.status != CRADLE_STATUS_OK)
    {
      Finish (grpc::Status (static_cast<grpc::StatusCode> (req.status), req.error));
      return;
    }

  /* The headers go at once, as a server of tonic sends them: a client
     takes the call for begun when they come, and zebra-rs's BFD takes the
     engine for there only then. Before an event they would not go. */
  if (!has_begun_)
    {
      has_begun_ = true;
      StartSendInitialMetadata ();
    }

  next_ = 0;
  server_->WriterBegin ();
  WriteNext ();
}

/* The request goes back to the main thread: for the next events, or, with
   the flag set, to be ended there. */
void
WatchFdbCall::GiveBack ()
{
  cradle_req_free_reply (&req);
  if (!server_->WriterResubmit (this))
    Finish (Unavailable ());
}

void
WatchFdbCall::WriteNext ()
{
  if (next_ < req.watch_fdb.n_events)
    {
      const cradle_fdb_event_t &e = req.watch_fdb.events[next_++];

      try
	{
	  event_.Clear ();
	  event_.set_mac (FormatMac (e.mac));
	  event_.set_bd (e.bd);
	  event_.set_event (e.event);
	  event_.set_port (e.port);
	}
      catch (...)
	{
	  cradle_req_cancel (&req);
	  GiveBack ();
	  return;
	}

      StartWrite (&event_);
      return;
    }

  GiveBack ();
}

void
WatchFdbCall::OnWriteDone (bool ok)
{
  /* the client is gone */
  if (!ok)
    {
      cradle_req_cancel (&req);
      GiveBack ();
      return;
    }

  WriteNext ();
}

void
WatchFdbCall::OnDone ()
{
  Server *server = server_;

  cradle_req_free_reply (&req);
  delete this;
  server->Done ();
}

grpc::ServerWriteReactor<cradle::v1::BfdEvent> *
Service::WatchBfd (Ctx *ctx, const cradle::v1::WatchBfdRequest *)
{
  WatchBfdCall *c = new WatchBfdCall (server_, ctx);

  server_->Submit (c);
  return c;
}

/* Nothing of the call may be touched after Finish(): OnDone() deletes it, on
   another thread. */
void
WatchBfdCall::Answered ()
{
  if (req.status != CRADLE_STATUS_OK)
    {
      Finish (grpc::Status (static_cast<grpc::StatusCode> (req.status), req.error));
      return;
    }

  /* The headers go at once, as a server of tonic sends them: a client
     takes the call for begun when they come, and zebra-rs's BFD takes the
     engine for there only then. Before an event they would not go. */
  if (!has_begun_)
    {
      has_begun_ = true;
      StartSendInitialMetadata ();
    }

  next_ = 0;
  server_->WriterBegin ();
  WriteNext ();
}

/* The request goes back to the main thread: for the next events, or, with
   the flag set, to be ended there. */
void
WatchBfdCall::GiveBack ()
{
  cradle_req_free_reply (&req);
  if (!server_->WriterResubmit (this))
    Finish (Unavailable ());
}

void
WatchBfdCall::WriteNext ()
{
  if (next_ < req.watch_bfd.n_events)
    {
      const cradle_bfd_event_t &e = req.watch_bfd.events[next_++];

      try
	{
	  event_.Clear ();
	  event_.set_discr (e.discr);
	  event_.set_kind (e.kind);
	}
      catch (...)
	{
	  cradle_req_cancel (&req);
	  GiveBack ();
	  return;
	}

      StartWrite (&event_);
      return;
    }

  GiveBack ();
}

void
WatchBfdCall::OnWriteDone (bool ok)
{
  /* the client is gone */
  if (!ok)
    {
      cradle_req_cancel (&req);
      GiveBack ();
      return;
    }

  WriteNext ();
}

void
WatchBfdCall::OnDone ()
{
  Server *server = server_;

  cradle_req_free_reply (&req);
  delete this;
  server->Done ();
}

grpc::ServerUnaryReactor *
Service::SetReplSeg (Ctx *ctx, const cradle::v1::ReplSeg *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_SET_REPL_SEG));
  auto &seg = c->req.set_repl_seg;
  std::string id = "replication segment " + request->sid ();
  cradle_ip_t ip;

  if (!ParseAddr (request->sid (), true, &ip))
    return Reject (ctx, id + ": the SID is not an IPv6 address");
  memcpy (seg.sid, ip.addr, sizeof (seg.sid));

  if (request->hop_limit_threshold () > 255)
    return Reject (ctx, id + ": " + std::to_string (request->hop_limit_threshold ()) +
			  " is not a hop limit");
  seg.hop_limit_threshold = request->hop_limit_threshold ();

  if (request->branches_size () > CRADLE_MAX_REPL_BRANCHES)
    return Reject (ctx, id + ": " + std::to_string (request->branches_size ()) + " branches, " +
			  std::to_string (CRADLE_MAX_REPL_BRANCHES) + " at most");
  for (const auto &branch : request->branches ())
    {
      cradle_repl_branch_t &b = seg.branches[seg.n_branches++];

      if (!ParseAddr (branch.sid (), true, &ip))
	return Reject (ctx, id + ": the SID of a branch, '" + branch.sid () +
			      "', is not an IPv6 address");
      memcpy (b.sid, ip.addr, sizeof (b.sid));
      b.nexthop_id = branch.nexthop_id ();
      b.is_local = branch.local ();
    }

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelReplSeg (Ctx *ctx, const cradle::v1::ReplSegDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_REPL_SEG));
  cradle_ip_t ip;

  if (!ParseAddr (request->sid (), true, &ip))
    return Reject (ctx,
		   "replication segment " + request->sid () + ": the SID is not an IPv6 address");
  memcpy (c->req.del_repl_seg.sid, ip.addr, sizeof (c->req.del_repl_seg.sid));

  server_->Submit (c.get ());
  return c.release ();
}

static std::string
BadMirrorPrefix (const std::string &prefix, uint32_t len)
{
  return "mirror route '" + prefix + "' with a length of " + std::to_string (len) +
	 " is not an IPv6 prefix";
}

grpc::ServerUnaryReactor *
Service::AddMirrorRoute (Ctx *ctx, const cradle::v1::MirrorRoute *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_MIRROR_ROUTE));
  auto &m = c->req.add_mirror_route;

  /* a length of 0 is one, here: the whole of what the context protects */
  if (request->prefix_len () > 128 ||
      !ParsePrefix (request->prefix () + "/" + std::to_string (request->prefix_len ()), true,
		    &m.prefix))
    return Reject (ctx, BadMirrorPrefix (request->prefix (), request->prefix_len ()));

  m.ctx = request->ctx ();
  m.behavior = request->behavior ();
  m.table_id = request->vrf_table_id ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelMirrorRoute (Ctx *ctx, const cradle::v1::MirrorRouteDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_MIRROR_ROUTE));
  auto &m = c->req.del_mirror_route;

  if (request->prefix_len () > 128 ||
      !ParsePrefix (request->prefix () + "/" + std::to_string (request->prefix_len ()), true,
		    &m.prefix))
    return Reject (ctx, BadMirrorPrefix (request->prefix (), request->prefix_len ()));

  m.ctx = request->ctx ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::AddGtpPdr (Ctx *ctx, const cradle::v1::GtpPdr *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ADD_GTP_PDR));
  auto &pdr = c->req.add_gtp_pdr;

  if (!ParseAnyAddr (request->dst (), &pdr.dst))
    return Reject (ctx, "GTP-U tunnel to '" + request->dst () + "': not an address");

  pdr.teid = request->teid ();
  pdr.table_id = request->vrf ();
  pdr.match_table_id = request->match_vrf ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DelGtpPdr (Ctx *ctx, const cradle::v1::GtpPdrDel *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DEL_GTP_PDR));
  auto &pdr = c->req.del_gtp_pdr;

  if (!ParseAnyAddr (request->dst (), &pdr.dst))
    return Reject (ctx, "GTP-U tunnel to '" + request->dst () + "': not an address");

  pdr.teid = request->teid ();
  pdr.match_table_id = request->match_vrf ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::ArmBfdEcho (Ctx *ctx, const cradle::v1::BfdEcho *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ARM_BFD_ECHO));
  auto &echo = c->req.arm_bfd_echo;
  std::string id = "BFD session " + std::to_string (request->discr ());

  if (!ParseAnyAddr (request->local (), &echo.local))
    return Reject (ctx, id + ": local '" + request->local () + "' is not an address");
  if (!ParseAddr (request->peer (), echo.local.is_ip6, &echo.peer))
    return Reject (ctx, id + ": peer '" + request->peer () + "' is not an IPv" +
			  (echo.local.is_ip6 ? "6" : "4") + " address, as local is");
  if (request->oif ().empty () || !CopyName (request->oif (), echo.oif))
    return Reject (ctx, id + ": oif '" + request->oif () + "' is not the name of an interface");

  if (request->discr () == 0 || request->tx_us () == 0 || request->detect_mult () == 0)
    return Reject (ctx, id + ": a discriminator, an interval and a multiplier are needed, " +
			  "none is 0");

  echo.discr = request->discr ();
  echo.tx_us = request->tx_us ();
  echo.detect_mult = request->detect_mult ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DisarmBfdEcho (Ctx *ctx, const cradle::v1::BfdKey *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DISARM_BFD_ECHO));

  c->req.disarm_bfd.discr = request->discr ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::ArmBfdDetect (Ctx *ctx, const cradle::v1::BfdDetect *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_ARM_BFD_DETECT));

  c->req.arm_bfd_detect.discr = request->discr ();
  c->req.arm_bfd_detect.detect_us = request->detect_us ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerUnaryReactor *
Service::DisarmBfdDetect (Ctx *ctx, const cradle::v1::BfdKey *request, Empty *)
{
  std::unique_ptr<Call> c (new Call (server_, ctx, CRADLE_OP_DISARM_BFD_DETECT));

  c->req.disarm_bfd.discr = request->discr ();

  server_->Submit (c.get ());
  return c.release ();
}

grpc::ServerWriteReactor<cradle::v1::DumpEntry> *
Service::Dump (Ctx *ctx, const cradle::v1::DumpRequest *request)
{
  DumpCall *c = new DumpCall (server_, ctx);

  c->req.dump.table = request->table ();
  c->req.dump.table_id = request->vrf ();
  c->req.dump.resolve = request->resolve ();

  server_->Submit (c);
  return c;
}

static void
FillNexthop (const cradle_dump_entry_t &e, cradle::v1::NexthopInfo *n)
{
  n->set_id (e.id);
  if (e.has_gateway)
    n->set_gateway (FormatAddr (e.gateway));
  n->set_oif (e.oif);
  n->set_flags (e.nh_flags);
  for (uint32_t i = 0; i < e.n_labels; i++)
    n->add_labels (e.labels[i]);
}

/* MplsDumpEntry.op, by Ilm.action */
static const char *
MplsOpName (uint32_t action)
{
  switch (action)
    {
    case CRADLE_MPLS_OP_SWAP:
      return "swap";
    case CRADLE_MPLS_OP_POP_L3:
      return "pop_l3";
    case CRADLE_MPLS_OP_POP:
      return "pop";
    case CRADLE_MPLS_OP_POP_L2:
      return "pop_l2";
    }
  return "unknown";
}

/* Srv6LocalSidEntry.behavior, by LocalSid.behavior */
static std::string
Srv6BehaviorName (uint32_t behavior)
{
  static const char *const names[] = {
    "End",   "End.X",	"End.DT4",  "End.DT6",	"End.DT46", "End.B6.Encaps", "uN",
    "uA",    "uA.lib",	"End.DT2U", "End.DT2M", "End.M",    "End.Replace",   "End.X.Replace",
    "End.T", "End.DX4", "End.DX6",  "End.DX2",	"End.DX2V", "End.Replicate",
  };

  if (behavior < sizeof (names) / sizeof (names[0]))
    return names[behavior];
  return "unknown";
}

static std::string
FormatAddr6 (const uint8_t *addr)
{
  char buf[INET6_ADDRSTRLEN] = "";

  inet_ntop (AF_INET6, addr, buf, sizeof (buf));
  return buf;
}

static void
FillDumpEntry (const cradle_dump_entry_t &e, cradle::v1::DumpEntry *entry)
{
  entry->Clear ();

  if (e.is_sid)
    {
      cradle::v1::Srv6LocalSidEntry *s = entry->mutable_srv6_localsid ();

      s->set_sid (FormatAddr (e.prefix));
      s->set_prefix_len (e.prefix.len);
      s->set_behavior (Srv6BehaviorName (e.action));
      s->set_flavors (e.flags);
      s->set_vrf (e.table_id);
      s->set_nexthop_id (e.id);
      if (e.has_nexthop)
	FillNexthop (e, s->mutable_nh ());
      return;
    }

  if (e.is_segs)
    {
      cradle::v1::Srv6EncapEntry *s = entry->mutable_srv6_encap ();

      s->set_nexthop_id (e.id);
      s->set_mode (e.srv6_mode == CRADLE_SRV6_MODE_INSERT ? "insert" : "encaps");
      for (uint32_t i = 0; i < e.n_segs; i++)
	s->add_segs (FormatAddr6 (e.segs[i]));
      return;
    }

  if (e.is_route)
    {
      cradle::v1::FibDumpEntry *f = entry->mutable_fib ();

      f->set_prefix (FormatAddr (e.prefix) + "/" + std::to_string (e.prefix.len));
      f->set_vrf (e.table_id);
      f->set_nexthop_id (e.id);
      f->set_flags (e.flags);
      if (e.has_nexthop)
	FillNexthop (e, f->mutable_nh ());
      return;
    }

  if (e.is_fdb)
    {
      cradle::v1::FdbDumpEntry *f = entry->mutable_fdb ();

      f->set_mac (FormatMac (e.mac));
      f->set_vlan (e.table_id);
      f->set_oif (e.oif);
      f->set_flags (e.flags);
      /* the field is named for the SID of an address behind SRv6, and is
	 where the engines say the VTEP or the PE of any other remote */
      if (e.has_gateway)
	f->set_remote_sid (FormatAddr (e.gateway));
      return;
    }

  if (e.is_ilm)
    {
      cradle::v1::MplsDumpEntry *m = entry->mutable_mpls ();

      m->set_label (e.label);
      m->set_op (MplsOpName (e.action));
      m->set_nexthop_id (e.id);
      m->set_vrf (e.table_id);
      if (e.has_nexthop)
	FillNexthop (e, m->mutable_nh ());
      return;
    }

  cradle::v1::NexthopDumpEntry *n = entry->mutable_nexthop ();

  n->set_id (e.id);
  if (e.has_gateway)
    n->set_gateway (FormatAddr (e.gateway));
  n->set_oif (e.oif);
  n->set_flags (e.nh_flags);
  n->set_backup_id (e.backup_id);
  for (uint32_t i = 0; i < e.n_labels; i++)
    n->add_labels (e.labels[i]);
  for (uint32_t i = 0; i < e.n_members; i++)
    n->add_group (e.members[i]);
}

/* Nothing of the call may be touched after Finish(): OnDone() deletes it, on
   another thread. */
void
DumpCall::Answered ()
{
  if (req.status != CRADLE_STATUS_OK)
    {
      Finish (grpc::Status (static_cast<grpc::StatusCode> (req.status), req.error));
      return;
    }

  next_ = 0;
  server_->WriterBegin ();
  WriteNext ();
}

void
DumpCall::WriteNext ()
{
  if (next_ < req.dump.n_entries)
    {
      try
	{
	  FillDumpEntry (req.dump.entries[next_++], &entry_);
	}
      catch (...)
	{
	  server_->WriterEnd ();
	  Finish (grpc::Status (grpc::StatusCode::INTERNAL, "cannot build the reply"));
	  return;
	}

      StartWrite (&entry_);
      return;
    }

  if (req.dump.is_last)
    {
      server_->WriterEnd ();
      Finish (grpc::Status::OK);
      return;
    }

  /* the cursor stays, the main thread goes on from it */
  cradle_req_free_reply (&req);
  if (!server_->WriterResubmit (this))
    Finish (Unavailable ());
}

void
DumpCall::OnWriteDone (bool ok)
{
  if (!ok)
    {
      server_->WriterEnd ();
      Finish (grpc::Status (grpc::StatusCode::CANCELLED, "the entries were not read"));
      return;
    }

  WriteNext ();
}

void
DumpCall::OnDone ()
{
  Server *server = server_;

  cradle_req_free_reply (&req);
  delete this;
  server->Done ();
}

/* Gives the replies of the main thread to grpc++. A call may be deleted by
   a thread of grpc++ as soon as it is finished. */
void
Server::Complete (cradle_req_t *list)
{
  for (cradle_req_t *r = list, *next; r; r = next)
    {
      next = r->next;
      static_cast<Pending *> (r->call)->Answered ();
    }
}

void
Server::Refuse (cradle_req_t *list)
{
  for (cradle_req_t *r = list, *next; r; r = next)
    {
      next = r->next;
      cradle_counter_inc (&bridge_->n_refused);
      static_cast<Pending *> (r->call)->Refused ();
    }
}

/* 1 if a server answers at the path, a file which is left over from an
   earlier run does not */
static bool
SocketIsInUse (const std::string &path)
{
  struct sockaddr_un sa = {};
  int fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  bool in_use;

  if (fd < 0)
    return false;

  sa.sun_family = AF_UNIX;
  strncpy (sa.sun_path, path.c_str (), sizeof (sa.sun_path) - 1);
  in_use = connect (fd, (struct sockaddr *) &sa, sizeof (sa)) == 0;
  close (fd);
  return in_use;
}

/*
 * grpc++ creates the file of the socket itself, with the mode which the
 * umask of the process gives. So it listens in a directory which only VPP
 * can enter, and the socket is moved to its path once its mode is set: it is
 * never reachable with another mode, and the umask of the process, which the
 * other threads share, is not touched. The move also replaces a socket which
 * an earlier run left behind. The group of the file is the group of VPP.
 */
bool
Server::Listen (std::string *error)
{
  size_t slash = path_.rfind ('/');
  std::string dir = path_.substr (0, slash) + "/.crXXXXXX";
  std::string tmp;
  int port = 0;

  if (SocketIsInUse (path_))
    {
      *error = path_ + " is in use by another server";
      return false;
    }

  if (mkdtemp (&dir[0]) == nullptr)
    {
      *error = "cannot create a directory next to " + path_ + ": " + strerror (errno);
      return false;
    }

  tmp = dir + "/s";

  /* the reference which Run() gives back with grpc_shutdown_blocking() */
  grpc_init ();

  service_ = std::make_unique<Service> (this);

  grpc::ServerBuilder builder;
  builder.AddListeningPort ("unix:" + tmp, grpc::InsecureServerCredentials (), &port);
  builder.SetMaxReceiveMessageSize (kMaxRequestSize);
  builder.RegisterService (service_.get ());
  server_ = builder.BuildAndStart ();

  if (!server_ || port == 0)
    *error = "grpc++ cannot listen on " + tmp;
  else if (chmod (tmp.c_str (), mode_) < 0)
    *error = "cannot set the mode of " + tmp + ": " + strerror (errno);
  else if (rename (tmp.c_str (), path_.c_str ()) < 0)
    *error = "cannot move the socket to " + path_ + ": " + strerror (errno);

  if (!error->empty ())
    {
      if (server_)
	server_->Shutdown ();
      server_.reset ();
      service_.reset ();
      grpc_shutdown_blocking ();
      unlink (tmp.c_str ());
    }

  rmdir (dir.c_str ());
  return error->empty ();
}

void
Server::Stop ()
{
  auto deadline = std::chrono::steady_clock::now () + kStopTimeout;

  /* The main thread no longer takes from requests. Every call is in one of
     the queues, or about to be pushed by a thread of grpc++, until it is
     finished here. The exception is a dump whose part is being written: it
     is not queued again once accepting_ is clear, and it is cancelled when
     the server shuts down. */
  {
    std::lock_guard<std::mutex> guard (stop_lock_);

    accepting_.store (false);
  }

  while (true)
    {
      Refuse (cradle_queue_take (&bridge_->requests));
      Complete (cradle_queue_take (&bridge_->replies));

      {
	std::lock_guard<std::mutex> guard (stop_lock_);

	if (in_flight_.load () == writing_.load ())
	  break;
      }

      if (std::chrono::steady_clock::now () > deadline)
	{
	  /* Shutdown() would wait forever for a call which is not finished,
	     so the server is left as it is. This is a bug if it happens. */
	  cradle_bridge_set_state (bridge_, CRADLE_SERVER_FAILED,
				   "calls were not answered when VPP stopped, "
				   "the server was not shut down");
	  (void) server_.release ();
	  (void) service_.release ();
	  unlink (path_.c_str ());
	  return;
	}

      usleep (1000);
    }

  server_->Shutdown (std::chrono::system_clock::now () + std::chrono::milliseconds (500));
  server_.reset ();
  service_.reset ();
  unlink (path_.c_str ());

  /* joins the threads of grpc++, so that none of them runs while the
     process exits */
  grpc_shutdown_blocking ();

  cradle_bridge_set_state (bridge_, CRADLE_SERVER_STOPPED, nullptr);
}

void
Server::Run ()
{
  std::string error;
  sigset_t set;
  bool ok = false;

  pthread_setname_np (pthread_self (), "cradle-ctl");

  /* Before the server is made: the threads of grpc++ are created from this
     one and get its CPUs. */
  if (!cpus_.empty ())
    {
      cpu_set_t cpus;

      CPU_ZERO (&cpus);
      for (uint32_t cpu : cpus_)
	if (cpu < CPU_SETSIZE)
	  CPU_SET (cpu, &cpus);
      bridge_->affinity_errno = pthread_setaffinity_np (pthread_self (), sizeof (cpus), &cpus);
    }

  /* The handlers of VPP for signals belong to its own threads. A fault of
     this side is still reported by them. */
  sigfillset (&set);
  for (int signum : { SIGSEGV, SIGBUS, SIGFPE, SIGILL, SIGABRT, SIGTRAP })
    sigdelset (&set, signum);
  pthread_sigmask (SIG_SETMASK, &set, nullptr);

  try
    {
      ok = Listen (&error);
    }
  catch (const std::exception &e)
    {
      error = e.what ();
    }
  catch (...)
    {
      error = "exception while starting the server";
    }

  cradle_bridge_set_state (bridge_, ok ? CRADLE_SERVER_LISTENING : CRADLE_SERVER_FAILED,
			   error.c_str ());
  cradle_queue_wake (&bridge_->requests);

  if (!ok)
    return;

  while (!stop_.load ())
    {
      cradle_queue_wait (&bridge_->replies);
      Complete (cradle_queue_take (&bridge_->replies));
    }

  Stop ();
}

} // namespace

int
cradle_server_start (cradle_bridge_t *b, const cradle_server_config_t *c)
{
  Server *server;
  int rv;

  try
    {
      server = new Server (b, c);
    }
  catch (...)
    {
      return -ENOMEM;
    }

  cradle_bridge_set_state (b, CRADLE_SERVER_STARTING, nullptr);
  b->server = server;

  if ((rv = server->StartThread ()))
    {
      b->server = nullptr;
      cradle_bridge_set_state (b, CRADLE_SERVER_STOPPED, nullptr);
      delete server;
      return -rv;
    }

  return 0;
}

void
cradle_server_stop (cradle_bridge_t *b)
{
  Server *server = static_cast<Server *> (b->server);

  if (server == nullptr)
    return;

  server->StopThread ();
  b->server = nullptr;
  delete server;
}
