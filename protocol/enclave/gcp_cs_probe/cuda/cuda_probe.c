#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef CUDA_RUNTIME_CHECK_ONLY

typedef int CUresult;
typedef int nvmlReturn_t;
typedef struct nvmlDevice_st *nvmlDevice_t;

enum { CUDA_SUCCESS = 0, NVML_SUCCESS = 0 };

static int library_available(const char *name) {
    void *library = dlopen(name, RTLD_NOW | RTLD_LOCAL);
    if (library == NULL) {
        return 0;
    }
    dlclose(library);
    return 1;
}

int main(void) {
    void *driver = dlopen("libcuda.so.1", RTLD_NOW | RTLD_LOCAL);
    int driver_api_version = 0;
    if (driver != NULL) {
        typedef CUresult (*cuDriverGetVersion_fn)(int *);
        cuDriverGetVersion_fn cuDriverGetVersion =
            (cuDriverGetVersion_fn)dlsym(driver, "cuDriverGetVersion");
        if (cuDriverGetVersion != NULL) {
            (void)cuDriverGetVersion(&driver_api_version);
        }
        dlclose(driver);
    }
    if (driver_api_version > 0) {
        printf("runtime_check: driver_api_version=%d\n", driver_api_version);
    } else {
        puts("runtime_check: driver_api_version=unavailable");
    }

    void *nvml = dlopen("libnvidia-ml.so.1", RTLD_NOW | RTLD_LOCAL);
    typedef nvmlReturn_t (*nvmlInit_fn)(void);
    typedef nvmlReturn_t (*nvmlShutdown_fn)(void);
    typedef nvmlReturn_t (*nvmlDeviceGetHandleByIndex_fn)(unsigned int,
                                                          nvmlDevice_t *);
    typedef nvmlReturn_t (*nvmlDeviceGetPersistenceMode_fn)(nvmlDevice_t,
                                                            unsigned int *);
    int persistence_known = 0;
    unsigned int persistence_mode = 0;
    if (nvml != NULL) {
        nvmlInit_fn nvmlInit = (nvmlInit_fn)dlsym(nvml, "nvmlInit_v2");
        nvmlShutdown_fn nvmlShutdown =
            (nvmlShutdown_fn)dlsym(nvml, "nvmlShutdown");
        nvmlDeviceGetHandleByIndex_fn nvmlDeviceGetHandleByIndex =
            (nvmlDeviceGetHandleByIndex_fn)dlsym(
                nvml, "nvmlDeviceGetHandleByIndex_v2");
        nvmlDeviceGetPersistenceMode_fn nvmlDeviceGetPersistenceMode =
            (nvmlDeviceGetPersistenceMode_fn)dlsym(
                nvml, "nvmlDeviceGetPersistenceMode");
        if (nvmlInit != NULL && nvmlShutdown != NULL &&
            nvmlDeviceGetHandleByIndex != NULL &&
            nvmlDeviceGetPersistenceMode != NULL &&
            nvmlInit() == NVML_SUCCESS) {
            nvmlDevice_t device = NULL;
            if (nvmlDeviceGetHandleByIndex(0, &device) == NVML_SUCCESS &&
                nvmlDeviceGetPersistenceMode(device, &persistence_mode) ==
                    NVML_SUCCESS) {
                persistence_known = 1;
            }
            nvmlShutdown();
        }
        dlclose(nvml);
    }
    if (persistence_known) {
        puts(persistence_mode == 1
                 ? "runtime_check: nvml_persistence=enabled"
                 : "runtime_check: nvml_persistence=disabled");
    } else {
        puts("runtime_check: nvml_persistence=unavailable");
    }

    puts(library_available("libcudart.so.13")
             ? "runtime_check: libcudart=available"
             : "runtime_check: libcudart=unavailable");
    puts(library_available("libcrypto.so.3")
             ? "runtime_check: libcrypto.so.3=available"
             : "runtime_check: libcrypto.so.3=unavailable");
    return 0;
}

#else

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

static int fail_cuda(const char *stage, CUresult code) {
    fprintf(stderr, "cuda_probe: %s curesult=%d\n", stage, code);
    return 1;
}

#define CHECK_CUDA(stage, expression)                          \
    do {                                                       \
        CUresult status = (expression);                        \
        if (status != CUDA_SUCCESS) {                           \
            result = fail_cuda((stage), status);                \
            goto cleanup;                                       \
        }                                                      \
    } while (0)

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

    CHECK_CUDA("init", cuInit(0));
    CHECK_CUDA("device_count", cuDeviceGetCount(&device_count));
    if (device_count != 1) {
        result = fail("device_count");
        goto cleanup;
    }
    CHECK_CUDA("device_get", cuDeviceGet(&device, 0));
    CHECK_CUDA("device_name", cuDeviceGetName(device_name, sizeof(device_name), device));
    if (strncmp(device_name, "NVIDIA H100", strlen("NVIDIA H100")) != 0) {
        result = fail("h100_name");
        goto cleanup;
    }
    CHECK_CUDA("compute_capability",
               cuDeviceComputeCapability(&major, &minor, device));
    if (major != 9 || minor != 0) {
        result = fail("h100_compute_capability");
        goto cleanup;
    }
    CHECK_CUDA("context", cuCtxCreate(&context, 0, device));
    CHECK_CUDA("module_load", cuModuleLoadData(&module, ptx));

    const float input[4] = {1.0f, 2.0f, 3.0f, 4.0f};
    const float weights[4] = {2.0f, -1.0f, 3.0f, 4.0f};
    float score = 0.0f;
    const float score_sentinel = -1.0f;
    CUfunction function;
    CHECK_CUDA("function_get",
               cuModuleGetFunction(&function, module, "classifier_score"));
    CHECK_CUDA("input_alloc", cuMemAlloc(&d_input, sizeof(input)));
    CHECK_CUDA("weights_alloc", cuMemAlloc(&d_weights, sizeof(weights)));
    CHECK_CUDA("score_alloc", cuMemAlloc(&d_score, sizeof(score)));
    CHECK_CUDA("input_copy", cuMemcpyHtoD(d_input, input, sizeof(input)));
    CHECK_CUDA("weights_copy", cuMemcpyHtoD(d_weights, weights, sizeof(weights)));
    CHECK_CUDA("score_init", cuMemcpyHtoD(d_score, &score_sentinel, sizeof(score_sentinel)));

    void *arguments[] = {&d_input, &d_weights, &d_score};
    CHECK_CUDA("launch",
               cuLaunchKernel(function, 1, 1, 1, 1, 1, 1, 0, NULL, arguments, NULL));
    CHECK_CUDA("synchronize", cuCtxSynchronize());
    CHECK_CUDA("score_copy", cuMemcpyDtoH(&score, d_score, sizeof(score)));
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

#endif
