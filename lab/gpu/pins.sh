# shellcheck shell=bash
# shellcheck disable=SC2034  # read by the scripts that source this file
# Every file the GPU lab kit downloads, pinned by version and SHA-256.
# Taken from the vendor's release page or package index on 2026-12-23.
# Distribution packages (jq, build tools, kernel headers) are not listed here:
# apt checks them against the signed Ubuntu index.

GO_VERSION=1.27.5
GO_URL="https://go.dev/dl/go$GO_VERSION.linux-amd64.tar.gz"
GO_SHA=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91

SNPGUEST_VERSION=0.12.0
SNPGUEST_URL="https://github.com/virtee/snpguest/releases/download/v$SNPGUEST_VERSION/snpguest"
SNPGUEST_SHA=71bdc1862543f5e566e5b2726d31f2216f4b558a006ad895ee929fbb84f2fb12

NVATTEST_VERSION=2.1.0
NVATTEST_BASE="https://developer.download.nvidia.com/compute/nvat/$NVATTEST_VERSION/local_installers"
NVATTEST_SHA_2204=3dbad9b174704c791f4c62efab7a15cf6c8dbbd9c7612dd8126e4c6c728b9ca8
NVATTEST_SHA_2404=0345dedb6f61aca3d14da2c1d02fae210851f87204fa256a0943d7bbbb07f6bb

# NVIDIA's CUDA apt repository, used only when the VM has no GPU driver.
NV_DRIVER_BRANCH=595
NV_DRIVER_VERSION=595.112.13-1ubuntu1
CUDA_KEYRING_SHA_2204=d93190d50b98ad4699ff40f4f7af50f16a76dac3bb8da1eaaf366d47898ff8df
CUDA_KEYRING_SHA_2404=d2a6b11c096396d868758b86dab1823b25e14d70333f1dfa74da5ddaf6a06dba

NCT_VERSION=1.20.3-1
NCT_BASE="https://nvidia.github.io/libnvidia-container/stable/deb/amd64"
# package name and sha256, one per line
NCT_DEBS="libnvidia-container1 7c129408d0b3a6c0cba555a5824cf3694bcdf36caf7ba08b970022c05614b304
libnvidia-container-tools 4ae4c17443879ea89b6edc8b0f90781bb10371db5e712b7b9ce413e2cb00462b
nvidia-container-toolkit-base 4c71bb7336a2730a039ee87ed70e518fa004474b73fceaa8be95d04c9920b79c
nvidia-container-toolkit 64253d6d92991f9b016ff30650c3eb7e0d51855f6f422bf6e80562760388f88c"

K3S_VERSION=v1.35.12+k3s1
K3S_BASE="https://github.com/k3s-io/k3s/releases/download/v1.35.12%2Bk3s1"
K3S_SHA=441bc6a6df0a6a6dae20a7519ac574b4c460676c5e910bdfe4e4218c74e33d24
K3S_AIRGAP_SHA=33821dc11f4c6860ed4e6beb09b1adaa7e04cc33ddc6fe814d681e3efc3ba119
K3S_INSTALL_URL="https://raw.githubusercontent.com/k3s-io/k3s/v1.35.12%2Bk3s1/install.sh"
K3S_INSTALL_SHA=8598e002e61d658fed7b7542fc6d2c66d8da6eae69e088830105d2ee1ffb6d91

HELM_VERSION=v3.19.0
HELM_URL="https://get.helm.sh/helm-$HELM_VERSION-linux-amd64.tar.gz"
HELM_SHA=a7f81ce08007091b86d8bd696eb4d86b8d0f2e1b9f6c714be62f82f96a594496

GPU_OPERATOR_VERSION=v26.7.3
GPU_OPERATOR_URL="https://helm.ngc.nvidia.com/nvidia/charts/gpu-operator-$GPU_OPERATOR_VERSION.tgz"
GPU_OPERATOR_SHA=506898724dc23aa55bbc9cbe6f3e28d413c20867e76715e726b6fff6ef13d4c7

# For the two node session (two-node.sh). Sums of the files and the chart index
# digests on 2026-12-24.
KUEUE_VERSION=v0.21.2
KUEUE_URL="https://github.com/kubernetes-sigs/kueue/releases/download/$KUEUE_VERSION/manifests.yaml"
KUEUE_SHA=ae04f2b736de3dca279bcb34d15ef5109dfd45599f573975ca6d04bb2226e910
VOLCANO_VERSION=v1.16.1
VOLCANO_URL="https://raw.githubusercontent.com/volcano-sh/volcano/$VOLCANO_VERSION/installer/volcano-development.yaml"
VOLCANO_SHA=af984f3f7fdf4e765fc928b6c3cdf565537d0d137d42a028ef61f42c20a4fafd
DRA_DRIVER_VERSION=0.5.1
DRA_DRIVER_URL="https://helm.ngc.nvidia.com/nvidia/charts/dra-driver-nvidia-gpu-$DRA_DRIVER_VERSION.tgz"
DRA_DRIVER_SHA=e82bb938db682520799a86c940bc25a343b808a28beacbfe231c632673d65ea2
HAMI_VERSION=2.11.1
HAMI_URL="https://project-hami.github.io/HAMi/charts/hami-$HAMI_VERSION.tgz"
HAMI_SHA=b1fb80428e9ed12d8d6f0ec5be93a4ab3fa82013137d05dc70c8fa44e44f5ce4

SLURM_VERSION=25.11.9
SLURM_URL="https://download.schedmd.com/slurm/slurm-$SLURM_VERSION.tar.bz2"
SLURM_SHA=d238138c6c029045f3764b75f142171266992d07f47970e089fae386b1031cdb

# The image of B1, B5 and the GPU workloads, by digest.
IMAGE_CUDA_PINNED="nvcr.io/nvidia/cuda:12.6.3-devel-ubuntu22.04@sha256:d49bb8a4ff97fb5fe477947a3f02aa8c0a53eae77e11f00ec28618a0bcaa2ad1"
IMAGE_BUSYBOX=docker.io/library/busybox:1.37.0@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028

# The container tools of hpc-containers.sh. The projects publish no sum file for
# these packages; the sums are of the files downloaded on 2026-12-24.
APPTAINER_VERSION=1.6.1
APPTAINER_BASE="https://github.com/apptainer/apptainer/releases/download/v$APPTAINER_VERSION"
APPTAINER_SHA=e1354c1906e464874c569f1403d9cca52d9e829abd10238344910a4b493e3586
APPTAINER_SUID_SHA=58b88438a43b6e5104d9163caed7e33471cbc3bb97c733792facab3a56e6e033

ENROOT_VERSION=4.2.1
ENROOT_URL="https://github.com/NVIDIA/enroot/releases/download/v$ENROOT_VERSION/enroot_$ENROOT_VERSION-1_amd64.deb"
ENROOT_SHA=5955c51e88df0c5ed538d87abb5264609d4bad55fa8570745ed5d4ec66c8ab91

# For slurm-cluster.sh. PyTorch from its own index (pip resolves the rest, so
# the wheels are pinned by version only), dcgm-exporter by digest.
TORCH_VERSION=2.9.1
TORCH_INDEX="https://download.pytorch.org/whl/cu126"
IMAGE_DCGM_EXPORTER="nvcr.io/nvidia/k8s/dcgm-exporter:4.6.1-4.8.4-distroless@sha256:148b0c025e5f2850256816fa33754fbf4733b7a086697a95613fc0ba3db5b003"
