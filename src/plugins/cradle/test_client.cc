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
  fprintf (stderr, "usage: cradle_test_client <socket> stats\n"
		   "       cradle_test_client <socket> unimplemented\n"
		   "       cradle_test_client <socket> bench <calls> <threads>\n"
		   "\n"
		   "stats          calls GetStats and prints the counters\n"
		   "unimplemented  expects UNIMPLEMENTED from an RPC VPP does not have\n"
		   "bench          calls GetStats <calls> times from <threads> threads\n");
  return 2;
}

static void
set_deadline (grpc::ClientContext *ctx)
{
  ctx->set_deadline (std::chrono::system_clock::now () + std::chrono::seconds (5));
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
  cradle::v1::FibSummaryRequest req;
  cradle::v1::FibSummary reply;
  grpc::Status s;

  set_deadline (&ctx);
  s = stub->GetFibSummary (&ctx, req, &reply);
  if (s.error_code () != grpc::StatusCode::UNIMPLEMENTED)
    {
      fprintf (stderr, "GetFibSummary: status %d, expected UNIMPLEMENTED\n", s.error_code ());
      return 1;
    }

  printf ("GetFibSummary: UNIMPLEMENTED\n");
  return 0;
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
  if (argc < 3)
    return usage ();

  std::shared_ptr<grpc::Channel> channel =
    grpc::CreateChannel (std::string ("unix:") + argv[1], grpc::InsecureChannelCredentials ());
  std::unique_ptr<Cradle::Stub> stub = Cradle::NewStub (channel);
  std::string command = argv[2];

  if (command == "stats" && argc == 3)
    return stats (stub.get ());
  if (command == "unimplemented" && argc == 3)
    return unimplemented (stub.get ());
  if (command == "bench" && argc == 5)
    return bench (channel, atol (argv[3]), atol (argv[4]));

  return usage ();
}
