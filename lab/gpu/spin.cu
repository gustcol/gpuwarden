// Keeps one GPU busy for the given number of seconds.
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <cuda_runtime.h>

__global__ void spin(float *a, size_t n) {
  size_t i = blockIdx.x * (size_t)blockDim.x + threadIdx.x;
  if (i < n) {
    float x = a[i];
    for (int k = 0; k < 20000; k++) x = x * 1.0000001f + 0.5f;
    a[i] = x;
  }
}

int main(int argc, char **argv) {
  int secs = argc > 1 ? atoi(argv[1]) : 60;
  size_t n = (size_t)1 << 26;
  float *d;
  if (cudaMalloc(&d, n * sizeof(float)) != cudaSuccess) {
    puts("cudaMalloc failed");
    return 1;
  }
  cudaMemset(d, 0, n * sizeof(float));
  time_t t0 = time(0);
  while (time(0) - t0 < secs) {
    spin<<<(n + 255) / 256, 256>>>(d, n);
    if (cudaDeviceSynchronize() != cudaSuccess) return 1;
  }
  cudaFree(d);
  puts("done");
  return 0;
}
