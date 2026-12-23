// hold MARKER SECONDS: fill the GPU with MARKER, keep the memory allocated and
// sleep. Used by the cross slice test, where the writer must still be holding
// its memory while the reader looks.
#include <cuda_runtime.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
  if (argc != 3 || strlen(argv[1]) < 16) {
    fprintf(stderr, "usage: hold MARKER SECONDS\n");
    return 2;
  }
  const size_t chunk = 64UL << 20, margin = 512UL << 20, len = strlen(argv[1]);
  char *host = (char *)malloc(chunk);
  if (!host) return 1;
  for (size_t i = 0; i < chunk; i++) host[i] = argv[1][i % len];
  size_t wrote = 0;
  for (;;) {
    size_t free_b = 0, total_b = 0;
    if (cudaMemGetInfo(&free_b, &total_b) != cudaSuccess || free_b < margin) break;
    void *d = NULL;
    if (cudaMalloc(&d, chunk) != cudaSuccess) break;
    if (cudaMemcpy(d, host, chunk, cudaMemcpyHostToDevice) != cudaSuccess) break;
    wrote += chunk;
  }
  cudaDeviceSynchronize();
  size_t free_b = 0, total_b = 0;
  cudaMemGetInfo(&free_b, &total_b);
  printf("HOLDING bytes=%zu total=%zu\n", wrote, total_b);
  fflush(stdout);
  sleep((unsigned)atoi(argv[2]));
  return 0;
}
