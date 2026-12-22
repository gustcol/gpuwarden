// GPUWarden B1: GPU memory residue probe.
//
//   probe write    MARKER CAP_MIB   fill GPU memory with MARKER, free it, exit
//   probe read     MARKER CAP_MIB   allocate GPU memory WITHOUT writing to it
//                                   and look for MARKER
//   probe selftest MARKER CAP_MIB   positive control: in one process, fill
//                                   memory from the CUDA stream-ordered pool,
//                                   free it back to the pool (kept, release
//                                   threshold at max) and allocate again, then
//                                   look for MARKER. Pool reuse hands back the
//                                   same memory without clearing it, so this
//                                   proves the reader sees residue when residue
//                                   exists, whatever the driver does on a plain
//                                   cudaFree/cudaMalloc.
//
// CAP_MIB limits how much memory is touched. 0 means as much as the GPU
// gives. Output lines (the Go side parses them):
//   UUID=<32 hex>
//   CUDA_DRIVER=<major.minor>     from cudaDriverGetVersion
//   NAME=<GPU name>               from cudaGetDeviceProperties
//   WROTE bytes=<n>
//   RESULT FOUND hits=<n> scanned=<bytes> nonzero=<bytes>
//   RESULT NOT_FOUND scanned=<bytes> nonzero=<bytes>
// nonzero counts the scanned bytes that were not 0: a reader that sees only
// zeros got memory the driver cleared.
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cuda_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <vector>

static const size_t CHUNK = 64UL << 20;     // 64 MiB per allocation
static const size_t MARGIN = 256UL << 20;   // left free for the context
static const size_t MIN_CHUNK = 1UL << 20;

static void print_uuid(void) {
  cudaDeviceProp p;
  if (cudaGetDeviceProperties(&p, 0) != cudaSuccess) {
    printf("UUID=unknown\n");
    return;
  }
  printf("UUID=");
  for (int i = 0; i < 16; i++) printf("%02x", (unsigned char)p.uuid.bytes[i]);
  printf("\n");
  int dv = 0;
  if (cudaDriverGetVersion(&dv) == cudaSuccess)
    printf("CUDA_DRIVER=%d.%d\n", dv / 1000, (dv % 1000) / 10);
  printf("NAME=%s\n", p.name);
}

// Fill GPU memory with the marker, repeated, in 64 MiB chunks. Returns the
// number of bytes written and keeps the allocations in bufs.
static size_t write_phase(const char *marker, size_t cap, std::vector<void *> &bufs) {
  size_t free_b = 0, total_b = 0;
  if (cudaMemGetInfo(&free_b, &total_b) != cudaSuccess) return 0;
  size_t budget = free_b > MARGIN ? free_b - MARGIN : 0;
  if (cap > 0 && budget > cap) budget = cap;
  unsigned char *host = (unsigned char *)malloc(CHUNK);
  if (!host) return 0;
  size_t m = strlen(marker);
  for (size_t i = 0; i < CHUNK; i++) host[i] = (unsigned char)marker[i % m];
  size_t wrote = 0;
  while (wrote + CHUNK <= budget) {
    void *d = NULL;
    if (cudaMalloc(&d, CHUNK) != cudaSuccess) {
      cudaGetLastError();
      break;
    }
    if (cudaMemcpy(d, host, CHUNK, cudaMemcpyHostToDevice) != cudaSuccess) {
      cudaGetLastError();
      cudaFree(d);
      break;
    }
    bufs.push_back(d);
    wrote += CHUNK;
  }
  free(host);
  return wrote;
}

// Scan one device buffer for the marker. Adds to hits and nonzero.
static bool scan_buf(void *d, size_t n, const char *marker, unsigned char *host,
                     size_t *hits, size_t *nonzero) {
  size_t m = strlen(marker);
  if (cudaMemcpy(host, d, n, cudaMemcpyDeviceToHost) != cudaSuccess) {
    cudaGetLastError();
    return false;
  }
  for (size_t i = 0; i < n; i++)
    if (host[i]) (*nonzero)++;
  const unsigned char *p = host;
  size_t left = n;
  while (left >= m) {
    const void *f = memmem(p, left, marker, m);
    if (!f) break;
    (*hits)++;
    size_t adv = (const unsigned char *)f - p + m;
    p += adv;
    left -= adv;
  }
  return true;
}

// Positive control through the stream-ordered pool. Returns bytes scanned;
// *wrote gets the bytes filled.
static size_t pool_selftest(const char *marker, size_t cap, size_t *wrote,
                            size_t *hits, size_t *nonzero) {
  *wrote = 0;
  *hits = 0;
  *nonzero = 0;
  cudaMemPool_t pool;
  if (cudaDeviceGetDefaultMemPool(&pool, 0) != cudaSuccess) return 0;
  uint64_t keep = UINT64_MAX;
  cudaMemPoolSetAttribute(pool, cudaMemPoolAttrReleaseThreshold, &keep);
  cudaStream_t s;
  if (cudaStreamCreate(&s) != cudaSuccess) return 0;
  size_t free_b = 0, total_b = 0;
  cudaMemGetInfo(&free_b, &total_b);
  size_t budget = free_b > MARGIN ? free_b - MARGIN : 0;
  if (cap > 0 && budget > cap) budget = cap;
  unsigned char *host = (unsigned char *)malloc(CHUNK);
  if (!host) return 0;
  size_t m = strlen(marker);
  for (size_t i = 0; i < CHUNK; i++) host[i] = (unsigned char)marker[i % m];
  std::vector<void *> bufs;
  while (*wrote + CHUNK <= budget) {
    void *d = NULL;
    if (cudaMallocAsync(&d, CHUNK, s) != cudaSuccess) {
      cudaGetLastError();
      break;
    }
    if (cudaMemcpyAsync(d, host, CHUNK, cudaMemcpyHostToDevice, s) != cudaSuccess) {
      cudaGetLastError();
      cudaFreeAsync(d, s);
      break;
    }
    bufs.push_back(d);
    *wrote += CHUNK;
  }
  for (size_t i = 0; i < bufs.size(); i++) cudaFreeAsync(bufs[i], s);
  size_t n = bufs.size();
  bufs.clear();
  for (size_t i = 0; i < n; i++) {
    void *d = NULL;
    if (cudaMallocAsync(&d, CHUNK, s) != cudaSuccess) {
      cudaGetLastError();
      break;
    }
    bufs.push_back(d);
  }
  cudaStreamSynchronize(s);
  size_t scanned = 0;
  for (size_t i = 0; i < bufs.size(); i++)
    if (scan_buf(bufs[i], CHUNK, marker, host, hits, nonzero)) scanned += CHUNK;
  for (size_t i = 0; i < bufs.size(); i++) cudaFreeAsync(bufs[i], s);
  cudaStreamSynchronize(s);
  cudaStreamDestroy(s);
  free(host);
  return scanned;
}

// Allocate as much as allowed (up to cap when cap > 0), never write to it,
// copy it back and look for the marker.
static size_t read_phase(const char *marker, size_t cap, size_t *hits, size_t *nonzero) {
  std::vector<void *> bufs;
  std::vector<size_t> sizes;
  size_t total = 0, chunk = CHUNK;
  while (chunk >= MIN_CHUNK) {
    if (cap > 0 && total + chunk > cap) {
      chunk /= 2;
      continue;
    }
    void *d = NULL;
    if (cudaMalloc(&d, chunk) == cudaSuccess) {
      bufs.push_back(d);
      sizes.push_back(chunk);
      total += chunk;
    } else {
      cudaGetLastError();
      chunk /= 2;
    }
  }
  unsigned char *host = (unsigned char *)malloc(CHUNK);
  size_t scanned = 0;
  *hits = 0;
  *nonzero = 0;
  if (host) {
    for (size_t i = 0; i < bufs.size(); i++)
      if (scan_buf(bufs[i], sizes[i], marker, host, hits, nonzero)) scanned += sizes[i];
    free(host);
  }
  for (size_t i = 0; i < bufs.size(); i++) cudaFree(bufs[i]);
  return scanned;
}

int main(int argc, char **argv) {
  if (argc != 4) {
    fprintf(stderr, "usage: probe write|read|selftest MARKER CAP_MIB\n");
    return 2;
  }
  const char *mode = argv[1], *marker = argv[2];
  size_t cap = (size_t)strtoull(argv[3], NULL, 10) << 20;
  bool selftest = !strcmp(mode, "selftest");
  bool do_write = !strcmp(mode, "write");
  bool do_read = !strcmp(mode, "read");
  if (!do_write && !do_read && !selftest) {
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
  }
  if (strlen(marker) < 16) {
    fprintf(stderr, "marker too short\n");
    return 2;
  }
  cudaError_t e = cudaFree(0);  // creates the context
  if (e != cudaSuccess) {
    fprintf(stderr, "no usable GPU: %s\n", cudaGetErrorString(e));
    return 3;
  }
  print_uuid();
  fflush(stdout);
  if (selftest) {
    size_t wrote = 0, hits = 0, nonzero = 0;
    size_t scanned = pool_selftest(marker, cap, &wrote, &hits, &nonzero);
    printf("WROTE bytes=%zu\n", wrote);
    if (hits > 0)
      printf("RESULT FOUND hits=%zu scanned=%zu nonzero=%zu\n", hits, scanned, nonzero);
    else
      printf("RESULT NOT_FOUND scanned=%zu nonzero=%zu\n", scanned, nonzero);
    return 0;
  }
  if (do_write) {
    std::vector<void *> bufs;
    size_t wrote = write_phase(marker, cap, bufs);
    cudaDeviceSynchronize();
    for (size_t i = 0; i < bufs.size(); i++) cudaFree(bufs[i]);  // freed, no reset
    printf("WROTE bytes=%zu\n", wrote);
    fflush(stdout);
  }
  if (do_read) {
    size_t hits = 0, nonzero = 0;
    size_t scanned = read_phase(marker, cap, &hits, &nonzero);
    if (hits > 0)
      printf("RESULT FOUND hits=%zu scanned=%zu nonzero=%zu\n", hits, scanned, nonzero);
    else
      printf("RESULT NOT_FOUND scanned=%zu nonzero=%zu\n", scanned, nonzero);
  }
  return 0;
}
