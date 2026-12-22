/*
 * Copyright 2026 The osvbng Authors
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Shared memory region setup and the driver attach handshake. The punt
 * fast path itself lives inline in bng_punt.h; this file owns
 * everything that happens once, on the main thread.
 */

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <errno.h>

#include <vlib/vlib.h>
#include <vlib/unix/unix.h>
#include <vlib/file.h>
#include <vlib/global_funcs.h>
#include <vnet/vnet.h>

#include <bng_punt/bng_punt.h>

static clib_error_t *bng_punt_attach_handler (clib_file_t *f);

/*
 * Give the region its size with every page of it taken. ftruncate alone
 * leaves the file sparse: a page comes from the filesystem when a ring
 * first reaches it, and one the filesystem no longer has is a SIGBUS in
 * the worker that writes it, with subscribers online. A container's
 * /dev/shm is 64 MB unless it is given more, and anything else may use
 * it too. The rings are written round and round, so every page is taken
 * sooner or later; taken here, a shortage is an error with a number in
 * it. Returns 0, or the errno (posix_fallocate does not set errno).
 */
static int
bng_punt_shm_reserve (int fd, u32 size)
{
  int rv;

  do
    rv = posix_fallocate (fd, 0, size);
  while (rv == EINTR);
  return rv;
}

int
bng_punt_shm_init (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;
  bng_punt_shm_header_t *hdr;
  u32 offset;
  int fd, rv;

  pm->n_punt_rings = vlib_get_n_threads ();
  pm->punt_ring_stride = sizeof (bng_punt_ring_header_t) +
			 pm->punt_ring_size * sizeof (bng_punt_desc_t);
  pm->shm_size =
    bng_punt_shm_calc_size (pm->n_punt_rings, pm->punt_ring_size,
			    pm->egress_ring_size, pm->slot_size);

  unlink (pm->shm_path);
  fd = open (pm->shm_path, O_CREAT | O_RDWR | O_TRUNC, 0600);
  if (fd < 0)
    {
      vlib_log_err (pm->log_class, "open %s: %s", pm->shm_path,
		    strerror (errno));
      return -1;
    }

  rv = bng_punt_shm_reserve (fd, pm->shm_size);
  if (rv != 0)
    {
      vlib_log_err (pm->log_class,
		    "cannot reserve %u bytes for the punt region %s: %s",
		    pm->shm_size, pm->shm_path, strerror (rv));
      /* What was taken before it ran out goes back. */
      unlink (pm->shm_path);
      close (fd);
      return -1;
    }

  pm->shm = mmap (NULL, pm->shm_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd,
		  0);
  if (pm->shm == MAP_FAILED)
    {
      vlib_log_err (pm->log_class, "mmap: %s", strerror (errno));
      close (fd);
      pm->shm = NULL;
      return -1;
    }
  pm->shm_fd = fd;

  hdr = (bng_punt_shm_header_t *) pm->shm;
  clib_memset (hdr, 0, sizeof (*hdr));
  hdr->magic = BNG_PUNT_SHM_MAGIC;
  hdr->version = BNG_PUNT_SHM_VERSION;
  hdr->n_punt_rings = pm->n_punt_rings;
  hdr->punt_ring_size = pm->punt_ring_size;
  hdr->punt_ring_stride = pm->punt_ring_stride;
  hdr->egress_ring_size = pm->egress_ring_size;
  hdr->slot_size = pm->slot_size;

  offset = sizeof (bng_punt_shm_header_t);
  hdr->punt_ring_offset = offset;
  offset += pm->n_punt_rings * pm->punt_ring_stride;

  hdr->egress_ring_offset = offset;
  pm->egress_ring = (bng_punt_ring_header_t *) ((u8 *) pm->shm + offset);
  offset += sizeof (bng_punt_ring_header_t);
  pm->egress_descs = (bng_punt_egress_desc_t *) ((u8 *) pm->shm + offset);
  offset += pm->egress_ring_size * sizeof (bng_punt_egress_desc_t);

  hdr->punt_data_offset = offset;
  pm->punt_data_offset = offset;
  offset += pm->n_punt_rings * pm->punt_ring_size * pm->slot_size;

  hdr->egress_data_offset = offset;
  pm->egress_data_offset = offset;

  /*
   * One ring per thread, each pointing at its own descriptor array and
   * its own data slots: after this, the punt path never touches memory
   * another thread writes.
   */
  vec_validate_aligned (pm->per_thread, pm->n_punt_rings - 1,
			CLIB_CACHE_LINE_BYTES);
  for (u32 t = 0; t < pm->n_punt_rings; t++)
    {
      bng_punt_per_thread_t *pt = vec_elt_at_index (pm->per_thread, t);
      u8 *ring_base =
	(u8 *) pm->shm + hdr->punt_ring_offset + t * pm->punt_ring_stride;

      pt->ring = (bng_punt_ring_header_t *) ring_base;
      pt->descs =
	(bng_punt_desc_t *) (ring_base + sizeof (bng_punt_ring_header_t));
      pt->data = (u8 *) pm->shm + pm->punt_data_offset +
		 (u64) t * pm->punt_ring_size * pm->slot_size;
      clib_memset (pt->ring, 0, sizeof (*pt->ring));
    }

  pm->punt_eventfd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  pm->egress_eventfd = eventfd (0, EFD_NONBLOCK | EFD_CLOEXEC);
  if (pm->punt_eventfd < 0 || pm->egress_eventfd < 0)
    {
      vlib_log_err (pm->log_class, "eventfd: %s", strerror (errno));
      return -1;
    }

  pm->shm_initialized = 1;

  vlib_log_info (pm->log_class,
		 "shm %s: %u bytes, %u punt ring(s) of %u, egress ring %u, "
		 "slot %u",
		 pm->shm_path, pm->shm_size, pm->n_punt_rings,
		 pm->punt_ring_size, pm->egress_ring_size, pm->slot_size);
  return 0;
}

/*
 * The driver connects to this socket and receives both eventfds over
 * SCM_RIGHTS. Passing fds rather than naming them keeps the region and
 * its wakeups tied to one VPP lifetime: a restarted VPP hands out new
 * fds and a stale driver sees its connection drop.
 */
int
bng_punt_eventfd_socket_init (vlib_main_t *vm)
{
  bng_punt_main_t *pm = &bng_punt_main;
  struct sockaddr_un addr;
  int fd;

  if (!pm->shm_initialized)
    return -1;

  unlink (pm->event_socket_path);

  fd = socket (AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
  if (fd < 0)
    {
      vlib_log_err (pm->log_class, "socket: %s", strerror (errno));
      return -1;
    }

  clib_memset (&addr, 0, sizeof (addr));
  addr.sun_family = AF_UNIX;
  strncpy (addr.sun_path, pm->event_socket_path, sizeof (addr.sun_path) - 1);

  if (bind (fd, (struct sockaddr *) &addr, sizeof (addr)) < 0)
    {
      vlib_log_err (pm->log_class, "bind %s: %s", pm->event_socket_path,
		    strerror (errno));
      close (fd);
      return -1;
    }

  if (listen (fd, 1) < 0)
    {
      vlib_log_err (pm->log_class, "listen: %s", strerror (errno));
      close (fd);
      return -1;
    }

  clib_file_t cf = {
    .read_function = bng_punt_attach_handler,
    .file_descriptor = fd,
    .description = format (0, "bng_punt-attach"),
  };
  pm->eventfd_listen_file_index = clib_file_add (&file_main, &cf);
  pm->eventfd_listen_fd = fd;

  vlib_log_info (pm->log_class, "attach socket: %s", pm->event_socket_path);
  return 0;
}

static clib_error_t *
bng_punt_attach_handler (clib_file_t *f)
{
  bng_punt_main_t *pm = &bng_punt_main;
  struct sockaddr_un client_addr;
  socklen_t client_len = sizeof (client_addr);
  struct msghdr msg = { 0 };
  struct iovec iov;
  char buf[1] = { 'V' };
  int fds[2];
  char cmsg_buf[CMSG_SPACE (sizeof (fds))];
  struct cmsghdr *cmsg;
  int client_fd;

  client_fd =
    accept (f->file_descriptor, (struct sockaddr *) &client_addr, &client_len);
  if (client_fd < 0)
    {
      if (errno != EAGAIN && errno != EWOULDBLOCK)
	vlib_log_err (pm->log_class, "accept: %s", strerror (errno));
      return 0;
    }

  fds[0] = pm->punt_eventfd;
  fds[1] = pm->egress_eventfd;

  iov.iov_base = buf;
  iov.iov_len = sizeof (buf);
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsg_buf;
  msg.msg_controllen = sizeof (cmsg_buf);

  cmsg = CMSG_FIRSTHDR (&msg);
  cmsg->cmsg_level = SOL_SOCKET;
  cmsg->cmsg_type = SCM_RIGHTS;
  cmsg->cmsg_len = CMSG_LEN (sizeof (fds));
  clib_memcpy (CMSG_DATA (cmsg), fds, sizeof (fds));

  if (sendmsg (client_fd, &msg, 0) < 0)
    {
      vlib_log_err (pm->log_class, "sendmsg: %s", strerror (errno));
      close (client_fd);
      return 0;
    }

  pm->client_connected = 1;
  vlib_log_notice (pm->log_class, "driver attached");

  close (client_fd);
  return 0;
}

void
bng_punt_shm_cleanup (void)
{
  bng_punt_main_t *pm = &bng_punt_main;

  if (pm->egress_file_index != ~0)
    {
      clib_file_del (&file_main,
		     clib_file_get (&file_main, pm->egress_file_index));
      pm->egress_file_index = ~0;
    }

  if (pm->eventfd_listen_file_index != ~0)
    {
      clib_file_del (&file_main,
		     clib_file_get (&file_main, pm->eventfd_listen_file_index));
      pm->eventfd_listen_file_index = ~0;
    }

  if (pm->eventfd_listen_fd >= 0)
    {
      close (pm->eventfd_listen_fd);
      pm->eventfd_listen_fd = -1;
      unlink (pm->event_socket_path);
    }

  if (pm->punt_eventfd >= 0)
    {
      close (pm->punt_eventfd);
      pm->punt_eventfd = -1;
    }

  if (pm->egress_eventfd >= 0)
    {
      close (pm->egress_eventfd);
      pm->egress_eventfd = -1;
    }

  if (pm->shm != NULL && pm->shm != MAP_FAILED)
    {
      munmap (pm->shm, pm->shm_size);
      pm->shm = NULL;
    }

  if (pm->shm_fd >= 0)
    {
      close (pm->shm_fd);
      pm->shm_fd = -1;
      unlink (pm->shm_path);
    }

  pm->shm_initialized = 0;
  pm->client_connected = 0;
}

static clib_error_t *
bng_punt_show_shm_command_fn (vlib_main_t *vm, unformat_input_t *input,
			      vlib_cli_command_t *cmd)
{
  bng_punt_main_t *pm = &bng_punt_main;
  bng_punt_shm_header_t *hdr;

  if (!pm->shm_initialized)
    {
      vlib_cli_output (vm, "shared memory: NOT INITIALIZED");
      return 0;
    }

  hdr = (bng_punt_shm_header_t *) pm->shm;

  vlib_cli_output (vm, "path      %s", pm->shm_path);
  vlib_cli_output (vm, "socket    %s", pm->event_socket_path);
  vlib_cli_output (vm, "size      %u bytes", pm->shm_size);
  vlib_cli_output (vm, "protocol  version %u (magic %s)", hdr->version,
		   hdr->magic == BNG_PUNT_SHM_MAGIC ? "ok" : "BAD");
  vlib_cli_output (vm, "driver    %s",
		   pm->client_connected ? "attached" : "not attached");
  vlib_cli_output (vm, "");
  vlib_cli_output (vm, "%-6s %10s %10s %10s %12s %10s", "ring", "head", "tail",
		   "pending", "ring-full", "truncated");

  for (u32 t = 0; t < pm->n_punt_rings; t++)
    {
      bng_punt_per_thread_t *pt = vec_elt_at_index (pm->per_thread, t);

      vlib_cli_output (
	vm, "%-6u %10llu %10llu %10llu %12llu %10llu", t,
	atomic_load_explicit (&pt->ring->head, memory_order_relaxed),
	atomic_load_explicit (&pt->ring->tail, memory_order_relaxed),
	bng_punt_ring_count (pt->ring), pt->ring_full, pt->truncated);
    }

  vlib_cli_output (vm, "");
  vlib_cli_output (vm, "egress   head %llu tail %llu pending %llu",
		   atomic_load_explicit (&pm->egress_ring->head,
					 memory_order_relaxed),
		   atomic_load_explicit (&pm->egress_ring->tail,
					 memory_order_relaxed),
		   bng_punt_ring_count (pm->egress_ring));
  vlib_cli_output (vm, "         transmitted %llu alloc-failures %llu",
		   pm->egress_transmitted, pm->egress_alloc_fail);
  vlib_cli_output (vm, "         routed %llu bad-table %llu",
		   pm->egress_routed, pm->egress_bad_table);
  vlib_cli_output (vm, "         to a tunnel or session %llu, bng_l2tp absent %llu",
		   pm->egress_entity, pm->egress_no_l2tp);

  return 0;
}

VLIB_CLI_COMMAND (bng_punt_show_shm_command, static) = {
  .path = "show bng_punt shm",
  .short_help = "show bng_punt shm",
  .function = bng_punt_show_shm_command_fn,
};
