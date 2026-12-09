/* SPDX-License-Identifier: Apache-2.0
 * Copyright (c) 2026 Kunihiro Ishiguro
 */

/* Called by both sides of the plugin, see bridge.h: libc only. */

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include <cradle/bridge.h>

int
cradle_bridge_init (cradle_bridge_t *b)
{
  memset (b, 0, sizeof (*b));
  b->requests.efd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  b->replies.efd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);

  if (b->requests.efd < 0 || b->replies.efd < 0)
    {
      int err = errno;

      cradle_bridge_free (b);
      return -err;
    }

  return 0;
}

void
cradle_bridge_free (cradle_bridge_t *b)
{
  if (b->requests.efd >= 0)
    close (b->requests.efd);
  if (b->replies.efd >= 0)
    close (b->replies.efd);
  b->requests.efd = b->replies.efd = -1;
}

uint32_t
cradle_bridge_get_state (cradle_bridge_t *b)
{
  return __atomic_load_n (&b->state, __ATOMIC_ACQUIRE);
}

void
cradle_bridge_set_state (cradle_bridge_t *b, uint32_t state, const char *error)
{
  snprintf (b->error, sizeof (b->error), "%s", error ? error : "");
  __atomic_store_n (&b->state, state, __ATOMIC_RELEASE);
}

void
cradle_counter_inc (uint64_t *c)
{
  __atomic_fetch_add (c, 1, __ATOMIC_RELAXED);
}

uint64_t
cradle_counter_get (uint64_t *c)
{
  return __atomic_load_n (c, __ATOMIC_RELAXED);
}

void
cradle_queue_wake (cradle_queue_t *q)
{
  uint64_t one = 1;

  /* the counter of an eventfd cannot overflow with ones in practice, and an
     fd which is already readable wakes the taker as well */
  if (write (q->efd, &one, sizeof (one)) < 0)
    {
    }
}

void
cradle_queue_ack (cradle_queue_t *q)
{
  uint64_t n;

  if (read (q->efd, &n, sizeof (n)) < 0)
    {
    }
}

void
cradle_queue_wait (cradle_queue_t *q)
{
  struct pollfd pfd = { .fd = q->efd, .events = POLLIN };

  while (poll (&pfd, 1, -1) < 0 && errno == EINTR)
    ;
  cradle_queue_ack (q);
}

void
cradle_queue_push_list (cradle_queue_t *q, cradle_req_t *newest, cradle_req_t *oldest)
{
  cradle_req_t *head = __atomic_load_n (&q->head, __ATOMIC_RELAXED);

  do
    oldest->next = head;
  while (
    !__atomic_compare_exchange_n (&q->head, &head, newest, 1, __ATOMIC_RELEASE, __ATOMIC_RELAXED));

  /* Whoever makes the queue non-empty wakes the taker. The taker clears the
     fd before it takes, so a request which is pushed after that finds the
     queue empty and wakes again. */
  if (head == 0)
    cradle_queue_wake (q);
}

void
cradle_queue_push (cradle_queue_t *q, cradle_req_t *r)
{
  cradle_queue_push_list (q, r, r);
}

cradle_req_t *
cradle_queue_take (cradle_queue_t *q)
{
  cradle_req_t *r = __atomic_exchange_n (&q->head, 0, __ATOMIC_ACQUIRE);
  cradle_req_t *oldest = 0, *next;

  while (r)
    {
      next = r->next;
      r->next = oldest;
      oldest = r;
      r = next;
    }

  return oldest;
}

void
cradle_req_fail (cradle_req_t *r, cradle_status_t status, const char *error)
{
  r->status = status;
  snprintf (r->error, sizeof (r->error), "%s", error ? error : "");
}

int
cradle_req_add_stat (cradle_req_t *r, const char *name, uint64_t packets)
{
  cradle_stat_t *e;

  if (r->get_stats.n_entries == r->get_stats.n_alloc)
    {
      uint32_t n = r->get_stats.n_alloc ? 2 * r->get_stats.n_alloc : 16;

      e = realloc (r->get_stats.entries, n * sizeof (*e));
      if (e == 0)
	return -1;
      r->get_stats.entries = e;
      r->get_stats.n_alloc = n;
    }

  e = r->get_stats.entries + r->get_stats.n_entries++;
  snprintf (e->name, sizeof (e->name), "%s", name);
  e->packets = packets;
  return 0;
}

cradle_dump_entry_t *
cradle_req_add_dump_entry (cradle_req_t *r)
{
  cradle_dump_entry_t *e;

  if (r->dump.n_entries == r->dump.n_alloc)
    {
      uint32_t n = r->dump.n_alloc ? 2 * r->dump.n_alloc : 64;

      e = realloc (r->dump.entries, n * sizeof (*e));
      if (e == 0)
	return 0;
      r->dump.entries = e;
      r->dump.n_alloc = n;
    }

  e = r->dump.entries + r->dump.n_entries++;
  memset (e, 0, sizeof (*e));
  return e;
}

cradle_fdb_event_t *
cradle_req_add_fdb_event (cradle_req_t *r)
{
  cradle_fdb_event_t *e;

  if (r->watch_fdb.n_events == r->watch_fdb.n_alloc)
    {
      uint32_t n = r->watch_fdb.n_alloc ? 2 * r->watch_fdb.n_alloc : 64;

      e = realloc (r->watch_fdb.events, n * sizeof (*e));
      if (e == 0)
	return 0;
      r->watch_fdb.events = e;
      r->watch_fdb.n_alloc = n;
    }

  e = r->watch_fdb.events + r->watch_fdb.n_events++;
  memset (e, 0, sizeof (*e));
  return e;
}

cradle_bfd_event_t *
cradle_req_add_bfd_event (cradle_req_t *r)
{
  cradle_bfd_event_t *e;

  if (r->watch_bfd.n_events == r->watch_bfd.n_alloc)
    {
      uint32_t n = r->watch_bfd.n_alloc ? 2 * r->watch_bfd.n_alloc : 16;

      e = realloc (r->watch_bfd.events, n * sizeof (*e));
      if (e == 0)
	return 0;
      r->watch_bfd.events = e;
      r->watch_bfd.n_alloc = n;
    }

  e = r->watch_bfd.events + r->watch_bfd.n_events++;
  memset (e, 0, sizeof (*e));
  return e;
}

/* The flag is the first byte of what a WatchFdb and a WatchBfd have, so it
   is one byte whichever of the two the request is. */
int
cradle_req_is_cancelled (cradle_req_t *r)
{
  return __atomic_load_n (&r->watch_fdb.is_cancelled, __ATOMIC_ACQUIRE) != 0;
}

void
cradle_req_cancel (cradle_req_t *r)
{
  __atomic_store_n (&r->watch_fdb.is_cancelled, 1, __ATOMIC_RELEASE);
}

int
cradle_dump_entry_set_members (cradle_dump_entry_t *e, const uint32_t *members, uint32_t n)
{
  if (n == 0)
    return 0;

  e->members = malloc (n * sizeof (members[0]));
  if (e->members == 0)
    return -1;

  memcpy (e->members, members, n * sizeof (members[0]));
  e->n_members = n;
  return 0;
}

void
cradle_req_free_reply (cradle_req_t *r)
{
  switch (r->op)
    {
    case CRADLE_OP_GET_STATS:
      free (r->get_stats.entries);
      r->get_stats.entries = 0;
      r->get_stats.n_entries = r->get_stats.n_alloc = 0;
      break;
    case CRADLE_OP_DUMP:
      for (uint32_t i = 0; i < r->dump.n_entries; i++)
	free (r->dump.entries[i].members);
      free (r->dump.entries);
      r->dump.entries = 0;
      r->dump.n_entries = r->dump.n_alloc = 0;
      break;
    case CRADLE_OP_WATCH_FDB:
      free (r->watch_fdb.events);
      r->watch_fdb.events = 0;
      r->watch_fdb.n_events = r->watch_fdb.n_alloc = 0;
      break;
    case CRADLE_OP_WATCH_BFD:
      free (r->watch_bfd.events);
      r->watch_bfd.events = 0;
      r->watch_bfd.n_events = r->watch_bfd.n_alloc = 0;
      break;
    default:
      break;
    }
}
