#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int CUresult;
typedef int CUdevice;
typedef unsigned long long CUdeviceptr;
typedef struct CUctx_st *CUcontext;
typedef struct CUmod_st *CUmodule;
typedef struct CUfunc_st *CUfunction;

enum { CUDA_SUCCESS = 0 };

#define LOAD_API(handle, name, type, out)                  \
    do {                                                   \
        *(out) = (type)dlsym((handle), (name));            \
        if (*(out) == NULL) {                              \
            return fail("driver_symbol");                 \
        }                                                  \
    } while (0)

static int fail(const char *stage) {
    fprintf(stderr, "cuda_probe: %s\n", stage);
    return 1;
}

static const char ptx[] =
    ".version 7.8\n"
    ".target sm_90\n"
    ".address_size 64\n"
    ".visible .entry classifier_score(\n"
    "    .param .u64 input_ptr,\n"
    "    .param .u64 weight_ptr,\n"
    "    .param .u64 output_ptr\n"
    ") {\n"
    "    .reg .b64 %rd<4>;\n"
    "    .reg .f32 %f<9>;\n"
    "    ld.param.u64 %rd1, [input_ptr];\n"
    "    ld.param.u64 %rd2, [weight_ptr];\n"
    "    ld.param.u64 %rd3, [output_ptr];\n"
    "    ld.global.f32 %f1, [%rd1];\n"
    "    ld.global.f32 %f2, [%rd1+4];\n"
    "    ld.global.f32 %f3, [%rd1+8];\n"
    "    ld.global.f32 %f4, [%rd1+12];\n"
    "    ld.global.f32 %f5, [%rd2];\n"
    "    ld.global.f32 %f6, [%rd2+4];\n"
    "    ld.global.f32 %f7, [%rd2+8];\n"
    "    ld.global.f32 %f8, [%rd2+12];\n"
    "    mul.rn.f32 %f1, %f1, %f5;\n"
    "    mul.rn.f32 %f2, %f2, %f6;\n"
    "    mul.rn.f32 %f3, %f3, %f7;\n"
    "    mul.rn.f32 %f4, %f4, %f8;\n"
    "    add.rn.f32 %f1, %f1, %f2;\n"
    "    add.rn.f32 %f1, %f1, %f3;\n"
    "    add.rn.f32 %f1, %f1, %f4;\n"
    "    st.global.f32 [%rd3], %f1;\n"
    "    ret;\n"
    "}\n";

int main(void) {
    void *driver = dlopen("libcuda.so.1", RTLD_NOW | RTLD_LOCAL);
    if (driver == NULL) {
        return fail("driver");
    }

    typedef CUresult (*cuInit_fn)(unsigned int);
    typedef CUresult (*cuDeviceGetCount_fn)(int *);
    typedef CUresult (*cuDeviceGet_fn)(CUdevice *, int);
    typedef CUresult (*cuDeviceGetName_fn)(char *, int, CUdevice);
    typedef CUresult (*cuDeviceComputeCapability_fn)(int *, int *, CUdevice);
    typedef CUresult (*cuCtxCreate_fn)(CUcontext *, unsigned int, CUdevice);
    typedef CUresult (*cuCtxDestroy_fn)(CUcontext);
    typedef CUresult (*cuModuleLoadData_fn)(CUmodule *, const void *);
    typedef CUresult (*cuModuleGetFunction_fn)(CUfunction *, CUmodule, const char *);
    typedef CUresult (*cuModuleUnload_fn)(CUmodule);
    typedef CUresult (*cuMemAlloc_fn)(CUdeviceptr *, size_t);
    typedef CUresult (*cuMemFree_fn)(CUdeviceptr);
    typedef CUresult (*cuMemcpyHtoD_fn)(CUdeviceptr, const void *, size_t);
    typedef CUresult (*cuMemcpyDtoH_fn)(void *, CUdeviceptr, size_t);
    typedef CUresult (*cuLaunchKernel_fn)(CUfunction, unsigned int, unsigned int,
                                         unsigned int, unsigned int, unsigned int,
                                         unsigned int, unsigned int, void *, void **,
                                         void **);
    typedef CUresult (*cuCtxSynchronize_fn)(void);

    cuInit_fn cuInit;
    cuDeviceGetCount_fn cuDeviceGetCount;
    cuDeviceGet_fn cuDeviceGet;
    cuDeviceGetName_fn cuDeviceGetName;
    cuDeviceComputeCapability_fn cuDeviceComputeCapability;
    cuCtxCreate_fn cuCtxCreate;
    cuCtxDestroy_fn cuCtxDestroy;
    cuModuleLoadData_fn cuModuleLoadData;
    cuModuleGetFunction_fn cuModuleGetFunction;
    cuModuleUnload_fn cuModuleUnload;
    cuMemAlloc_fn cuMemAlloc;
    cuMemFree_fn cuMemFree;
    cuMemcpyHtoD_fn cuMemcpyHtoD;
    cuMemcpyDtoH_fn cuMemcpyDtoH;
    cuLaunchKernel_fn cuLaunchKernel;
    cuCtxSynchronize_fn cuCtxSynchronize;

    LOAD_API(driver, "cuInit", cuInit_fn, &cuInit);
    LOAD_API(driver, "cuDeviceGetCount", cuDeviceGetCount_fn, &cuDeviceGetCount);
    LOAD_API(driver, "cuDeviceGet", cuDeviceGet_fn, &cuDeviceGet);
    LOAD_API(driver, "cuDeviceGetName", cuDeviceGetName_fn, &cuDeviceGetName);
    LOAD_API(driver, "cuDeviceComputeCapability", cuDeviceComputeCapability_fn,
             &cuDeviceComputeCapability);
    LOAD_API(driver, "cuCtxCreate_v2", cuCtxCreate_fn, &cuCtxCreate);
    LOAD_API(driver, "cuCtxDestroy_v2", cuCtxDestroy_fn, &cuCtxDestroy);
    LOAD_API(driver, "cuModuleLoadData", cuModuleLoadData_fn, &cuModuleLoadData);
    LOAD_API(driver, "cuModuleGetFunction", cuModuleGetFunction_fn,
             &cuModuleGetFunction);
    LOAD_API(driver, "cuModuleUnload", cuModuleUnload_fn, &cuModuleUnload);
    LOAD_API(driver, "cuMemAlloc_v2", cuMemAlloc_fn, &cuMemAlloc);
    LOAD_API(driver, "cuMemFree_v2", cuMemFree_fn, &cuMemFree);
    LOAD_API(driver, "cuMemcpyHtoD_v2", cuMemcpyHtoD_fn, &cuMemcpyHtoD);
    LOAD_API(driver, "cuMemcpyDtoH_v2", cuMemcpyDtoH_fn, &cuMemcpyDtoH);
    LOAD_API(driver, "cuLaunchKernel", cuLaunchKernel_fn, &cuLaunchKernel);
    LOAD_API(driver, "cuCtxSynchronize", cuCtxSynchronize_fn, &cuCtxSynchronize);

    CUcontext context = NULL;
    CUmodule module = NULL;
    CUdeviceptr d_input = 0, d_weights = 0, d_score = 0;
    int result = 1;
    int device_count = 0;
    CUdevice device;
    char device_name[256] = {0};
    int major = 0, minor = 0;

    if (cuInit(0) != CUDA_SUCCESS || cuDeviceGetCount(&device_count) != CUDA_SUCCESS ||
        device_count != 1) {
        result = fail("device_count");
        goto cleanup;
    }
    if (cuDeviceGet(&device, 0) != CUDA_SUCCESS ||
        cuDeviceGetName(device_name, sizeof(device_name), device) != CUDA_SUCCESS ||
        strncmp(device_name, "NVIDIA H100", strlen("NVIDIA H100")) != 0 ||
        cuDeviceComputeCapability(&major, &minor, device) != CUDA_SUCCESS ||
        major != 9 || minor != 0) {
        result = fail("h100");
        goto cleanup;
    }
    if (cuCtxCreate(&context, 0, device) != CUDA_SUCCESS) {
        result = fail("context");
        goto cleanup;
    }
    if (cuModuleLoadData(&module, ptx) != CUDA_SUCCESS) {
        result = fail("module");
        goto cleanup;
    }

    const float input[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float weights[4] = {2.0f, -1.0f, 3.0f, 4.0f};
    float score = 0.0f;
    CUfunction function;
    if (cuModuleGetFunction(&function, module, "classifier_score") != CUDA_SUCCESS ||
        cuMemAlloc(&d_input, sizeof(input)) != CUDA_SUCCESS ||
        cuMemAlloc(&d_weights, sizeof(weights)) != CUDA_SUCCESS ||
        cuMemAlloc(&d_score, sizeof(score)) != CUDA_SUCCESS ||
        cuMemcpyHtoD(d_input, input, sizeof(input)) != CUDA_SUCCESS ||
        cuMemcpyHtoD(d_weights, weights, sizeof(weights)) != CUDA_SUCCESS) {
        result = fail("memory");
        goto cleanup;
    }

    void *arguments[] = {&d_input, &d_weights, &d_score};
    if (cuLaunchKernel(function, 1, 1, 1, 1, 1, 1, 0, NULL, arguments, NULL) !=
            CUDA_SUCCESS ||
        cuCtxSynchronize() != CUDA_SUCCESS ||
        cuMemcpyDtoH(&score, d_score, sizeof(score)) != CUDA_SUCCESS) {
        result = fail("launch");
        goto cleanup;
    }
    if (score != 25.0f) {
        result = fail("result");
        goto cleanup;
    }
    result = 0;

cleanup:
    if (d_score != 0) cuMemFree(d_score);
    if (d_weights != 0) cuMemFree(d_weights);
    if (d_input != 0) cuMemFree(d_input);
    if (module != NULL) cuModuleUnload(module);
    if (context != NULL) cuCtxDestroy(context);
    dlclose(driver);
    return result;
}
