// One process of a pod on a shared GPU. It holds a context and 256 MiB and does
// nothing, until /tmp/busy exists: then it keeps the GPU busy. So the same
// process is first idle and later busy. Used by shared-usage.sh.
#include <cstdio>
#include <unistd.h>
#include <cuda_runtime.h>

__global__ void work(float *a, size_t n) {
  size_t i = blockIdx.x * (size_t)blockDim.x + threadIdx.x;
  if (i < n) {
    float x = a[i];
    for (int k = 0; k < 20000; k++) x = x * 1.0000001f + 0.5f;
    a[i] = x;
  }
}

int main() {
  size_t n = (size_t)1 << 26;
  float *d;
  if (cudaMalloc(&d, n * sizeof(float)) != cudaSuccess) {
    puts("cudaMalloc failed");
    return 1;
  }
  cudaMemset(d, 0, n * sizeof(float));
  if (cudaDeviceSynchronize() != cudaSuccess) return 1;
  puts("READY");
  fflush(stdout);
  for (;;) {
    if (access("/tmp/busy", F_OK) != 0) {
      sleep(1);
      continue;
    }
    work<<<(n + 255) / 256, 256>>>(d, n);
    if (cudaDeviceSynchronize() != cudaSuccess) return 1;
  }
}
