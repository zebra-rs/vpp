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

#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <memory>
#include <string>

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

/* how long the calls which are in flight get to finish when VPP stops */
const auto kStopTimeout = std::chrono::seconds (2);

class Server;

/* One unary call which the main thread answers. It lives from the handler
   of the RPC to OnDone(), also when the client cancels: the request is
   executed anyway and grpc++ drops the reply. */
class Call : public grpc::ServerUnaryReactor
{
public:
  Call (Server *server, cradle_op_t op) : server_ (server)
  {
    memset (&req, 0, sizeof (req));
    req.call = this;
    req.op = op;
  }

  /* Copies the reply of the main thread into the message of the RPC. Called
     by the control thread when status is OK. */
  virtual void FillReply () = 0;

  void OnDone () override;
  void
  OnCancel () override
  {
  }

  cradle_req_t req;

private:
  Server *server_;
};

class GetStatsCall final : public Call
{
public:
  GetStatsCall (Server *server, cradle::v1::StatsReply *reply)
      : Call (server, CRADLE_OP_GET_STATS), reply_ (reply)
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

/* The RPCs which are not overridden here answer UNIMPLEMENTED, that is what
   the generated base class does. */
class Service final : public Cradle::CallbackService
{
public:
  explicit Service (Server *server) : server_ (server) {}

  grpc::ServerUnaryReactor *GetStats (grpc::CallbackServerContext *,
				      const cradle::v1::StatsRequest *,
				      cradle::v1::StatsReply *reply) override;

private:
  Server *server_;
};

class Server
{
public:
  Server (cradle_bridge_t *bridge, const cradle_server_config_t *c)
      : bridge_ (bridge), path_ (c->socket_path), mode_ (c->socket_mode)
  {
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
  grpc::ServerUnaryReactor *
  Submit (Call *c)
  {
    in_flight_.fetch_add (1);

    /* A call which reads accepting_ before Stop() clears it is still pushed:
       Stop() takes from requests until nothing is in flight. */
    if (accepting_.load ())
      {
	cradle_counter_inc (&bridge_->n_calls);
	cradle_queue_push (&bridge_->requests, &c->req);
      }
    else
      {
	cradle_counter_inc (&bridge_->n_refused);
	c->Finish (Unavailable ());
      }

    return c;
  }

  void
  Done ()
  {
    in_flight_.fetch_sub (1);
  }

private:
  static grpc::Status
  Unavailable ()
  {
    return grpc::Status (grpc::StatusCode::UNAVAILABLE, "VPP is stopping");
  }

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
  std::atomic<bool> stop_{ false };
  std::atomic<bool> accepting_{ true };
  std::atomic<long> in_flight_{ 0 };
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

grpc::ServerUnaryReactor *
Service::GetStats (grpc::CallbackServerContext *, const cradle::v1::StatsRequest *,
		   cradle::v1::StatsReply *reply)
{
  return server_->Submit (new GetStatsCall (server_, reply));
}

/* Gives the replies of the main thread to grpc++. A call may be deleted by
   a thread of grpc++ as soon as it is finished. */
void
Server::Complete (cradle_req_t *list)
{
  for (cradle_req_t *r = list, *next; r; r = next)
    {
      Call *c = static_cast<Call *> (r->call);

      next = r->next;

      if (r->status != CRADLE_STATUS_OK)
	{
	  c->Finish (grpc::Status (static_cast<grpc::StatusCode> (r->status), r->error));
	  continue;
	}

      try
	{
	  c->FillReply ();
	}
      catch (...)
	{
	  c->Finish (grpc::Status (grpc::StatusCode::INTERNAL, "cannot build the reply"));
	  continue;
	}

      c->Finish (grpc::Status::OK);
    }
}

void
Server::Refuse (cradle_req_t *list)
{
  for (cradle_req_t *r = list, *next; r; r = next)
    {
      next = r->next;
      cradle_counter_inc (&bridge_->n_refused);
      static_cast<Call *> (r->call)->Finish (Unavailable ());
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
     finished here. */
  accepting_.store (false);

  while (true)
    {
      Refuse (cradle_queue_take (&bridge_->requests));
      Complete (cradle_queue_take (&bridge_->replies));

      if (in_flight_.load () == 0)
	break;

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
