// GPUWarden B7: what one client of a shared GPU can do to another.
//
//   probe hold      MARKER SECONDS UUID [HANDLE]  hold MARKER in GPU memory and
//                                                 keep checking own work
//   probe selffault MARKER SECONDS UUID           the same, then make an invalid
//                                                 memory access in this process
//   probe ipc       MARKER HANDLE                 open the holder's buffer through
//                                                 CUDA IPC and look for MARKER
//   probe fault     UUID                          make one invalid memory access
//
// UUID is the GPU the caller checked. A mode that faults does nothing on any
// other GPU; hold takes "any". Output lines (the Go side parses them):
//   UUID=<32 hex>
//   READY
//   BEAT <n>                      one round of own work was right
//   FAIL <CUDA error name>        a CUDA call failed
//   CORRUPT <what>                a result or the marker changed
//   FAULT_LAUNCHED                the invalid access is about to run
//   FAULT err=<CUDA error name>   the access raised an error
//   NOFAULT                       the access raised nothing
//   FAULT_SKIPPED                 this is not the GPU that was checked
//   RESULT FOUND|NOT_FOUND hits=<n> scanned=<bytes> nonzero=<bytes>
//   DONE                          the holder reached SECONDS
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <cuda_runtime.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const size_t BUF = 64UL << 20;  // held, and freed again, 64 MiB each
static const int WORK = 1 << 20;       // ints the kernel computes

static volatile sig_atomic_t stop = 0;
static void on_term(int sig) {
  (void)sig;
  stop = 1;
}

__global__ void work_kernel(int *out, int n, int round) {
  int i = blockIdx.x * blockDim.x + threadIdx.x;
  if (i < n) out[i] = i * 3 + round;
}

// The pointer comes from the host, so the compiler cannot remove the write.
__global__ void bad_kernel(volatile int *p) { *p = 1; }

static void device_uuid(char *out) {
  cudaDeviceProp p;
  out[0] = 0;
  if (cudaGetDeviceProperties(&p, 0) != cudaSuccess) return;
  for (int i = 0; i < 16; i++) sprintf(out + 2 * i, "%02x", (unsigned char)p.uuid.bytes[i]);
}

#define CHECK(call)                                  \
  do {                                               \
    cudaError_t err_ = (call);                       \
    if (err_ != cudaSuccess) {                       \
      printf("FAIL %s\n", cudaGetErrorName(err_));   \
      return 1;                                      \
    }                                                \
  } while (0)

static void launch_bad(void) {
  printf("FAULT_LAUNCHED\n");
  bad_kernel<<<1, 1>>>((volatile int *)NULL);
}

// hold keeps a marker buffer and checks its own work until SECONDS passed or
// SIGTERM came. It synchronizes before it leaves: a client that dies with work
// outstanding can leave an MPS server in a bad state.
static int hold(const char *marker, int seconds, bool fault, const char *handle) {
  unsigned char *host = (unsigned char *)malloc(BUF), *back = (unsigned char *)malloc(BUF);
  int *result = (int *)malloc(WORK * sizeof(int));
  if (!host || !back || !result) return 2;
  size_t m = strlen(marker);
  for (size_t i = 0; i < BUF; i++) host[i] = (unsigned char)marker[i % m];
  void *held = NULL, *freed = NULL;
  int *out = NULL;
  CHECK(cudaMalloc(&held, BUF));
  CHECK(cudaMemcpy(held, host, BUF, cudaMemcpyHostToDevice));
  CHECK(cudaMalloc(&freed, BUF));
  CHECK(cudaMemcpy(freed, host, BUF, cudaMemcpyHostToDevice));
  CHECK(cudaMalloc(&out, WORK * sizeof(int)));
  CHECK(cudaFree(freed));  // the other client may be given this memory
  CHECK(cudaDeviceSynchronize());
  if (handle) {
    cudaIpcMemHandle_t h;
    CHECK(cudaIpcGetMemHandle(&h, held));
    char tmp[512];
    snprintf(tmp, sizeof tmp, "%s.tmp", handle);
    FILE *f = fopen(tmp, "wb");
    if (!f || fwrite(&h, sizeof h, 1, f) != 1 || fclose(f) != 0 || rename(tmp, handle) != 0) return 2;
  }
  printf("READY\n");
  FILE *ready = handle ? NULL : fopen("/work/ready", "w");  // the reader makes it in the control
  if (ready) fclose(ready);
  time_t end = time(NULL) + seconds;
  for (int round = 1; !stop && time(NULL) < end; round++) {
    work_kernel<<<WORK / 256, 256>>>(out, WORK, round);
    CHECK(cudaGetLastError());
    CHECK(cudaDeviceSynchronize());
    CHECK(cudaMemcpy(result, out, WORK * sizeof(int), cudaMemcpyDeviceToHost));
    for (int i = 0; i < WORK; i++)
      if (result[i] != i * 3 + round) {
        printf("CORRUPT result\n");
        return 1;
      }
    if (round % 10 == 0) {
      CHECK(cudaMemcpy(back, held, BUF, cudaMemcpyDeviceToHost));
      if (memcmp(back, host, BUF) != 0) {
        printf("CORRUPT marker\n");
        return 1;
      }
    }
    if (round % 5 == 0) printf("BEAT %d\n", round);
    if (fault && round == 10) launch_bad();  // the next checks must fail
    usleep(100000);
  }
  CHECK(cudaDeviceSynchronize());
  if (!stop) printf("DONE\n");
  return 0;
}

static int ipc(const char *marker, const char *handle) {
  cudaIpcMemHandle_t h;
  FILE *f = fopen(handle, "rb");
  if (!f || fread(&h, sizeof h, 1, f) != 1) return 2;
  fclose(f);
  void *shared = NULL;
  CHECK(cudaIpcOpenMemHandle(&shared, h, cudaIpcMemLazyEnablePeerAccess));
  unsigned char *host = (unsigned char *)malloc(BUF);
  if (!host) return 2;
  CHECK(cudaMemcpy(host, shared, BUF, cudaMemcpyDeviceToHost));
  size_t m = strlen(marker), hits = 0, nonzero = 0, left = BUF;
  for (size_t i = 0; i < BUF; i++)
    if (host[i]) nonzero++;
  const unsigned char *p = host;
  while (left >= m) {
    const void *at = memmem(p, left, marker, m);
    if (!at) break;
    hits++;
    size_t adv = (const unsigned char *)at - p + m;
    p += adv;
    left -= adv;
  }
  CHECK(cudaIpcCloseMemHandle(shared));
  printf("RESULT %s hits=%zu scanned=%zu nonzero=%zu\n", hits ? "FOUND" : "NOT_FOUND", hits, BUF, nonzero);
  return 0;
}

int main(int argc, char **argv) {
  setvbuf(stdout, NULL, _IOLBF, 0);
  signal(SIGTERM, on_term);
  const char *mode = argc > 1 ? argv[1] : "";
  bool is_hold = !strcmp(mode, "hold") && (argc == 5 || argc == 6);
  bool is_self = !strcmp(mode, "selffault") && argc == 5;
  bool is_ipc = !strcmp(mode, "ipc") && argc == 4;
  bool is_fault = !strcmp(mode, "fault") && argc == 3;
  if (!is_hold && !is_self && !is_ipc && !is_fault) {
    fprintf(stderr, "usage: probe hold|selffault|ipc|fault ...\n");
    return 2;
  }
  if (!is_fault && strlen(argv[2]) < 16) {
    fprintf(stderr, "marker too short\n");
    return 2;
  }
  CHECK(cudaFree(0));  // creates the context
  char uuid[33];
  device_uuid(uuid);
  printf("UUID=%s\n", uuid[0] ? uuid : "unknown");
  if (is_ipc) return ipc(argv[2], argv[3]);
  const char *want = is_fault ? argv[2] : argv[4];
  if ((is_fault || is_self) && strcmp(want, uuid) != 0) {
    printf("FAULT_SKIPPED\n");
    return 0;
  }
  if (is_fault) {
    launch_bad();
    cudaError_t err = cudaGetLastError();
    if (err == cudaSuccess) err = cudaDeviceSynchronize();
    if (err == cudaSuccess)
      printf("NOFAULT\n");
    else
      printf("FAULT err=%s\n", cudaGetErrorName(err));
    return 0;
  }
  return hold(argv[2], atoi(argv[3]), is_self, argc == 6 ? argv[5] : NULL);
}
