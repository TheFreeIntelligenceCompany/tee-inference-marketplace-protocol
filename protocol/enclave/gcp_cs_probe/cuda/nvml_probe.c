#define _GNU_SOURCE

#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

typedef int nvmlReturn_t;
typedef struct nvmlDevice_st *nvmlDevice_t;

enum { NVML_SUCCESS = 0 };

static int fail(const char *stage) {
    fprintf(stderr, "nvml_probe: %s\n", stage);
    return 1;
}

#define LOAD_NVML(handle, name, type, out)             \
    do {                                               \
        *(out) = (type)dlsym((handle), (name));        \
        if (*(out) == NULL) {                          \
            dlclose(handle);                           \
            return fail("symbol");                    \
        }                                              \
    } while (0)

int main(void) {
    void *nvml = dlopen("libnvidia-ml.so.1", RTLD_NOW | RTLD_LOCAL);
    if (nvml == NULL) {
        return fail("library");
    }

    typedef nvmlReturn_t (*nvmlInit_fn)(void);
    typedef nvmlReturn_t (*nvmlDeviceGetCount_fn)(unsigned int *);
    typedef nvmlReturn_t (*nvmlDeviceGetHandleByIndex_fn)(unsigned int,
                                                          nvmlDevice_t *);
    typedef nvmlReturn_t (*nvmlDeviceGetName_fn)(nvmlDevice_t, char *,
                                                 unsigned int);
    typedef nvmlReturn_t (*nvmlShutdown_fn)(void);

    nvmlInit_fn nvmlInit;
    nvmlDeviceGetCount_fn nvmlDeviceGetCount;
    nvmlDeviceGetHandleByIndex_fn nvmlDeviceGetHandleByIndex;
    nvmlDeviceGetName_fn nvmlDeviceGetName;
    nvmlShutdown_fn nvmlShutdown;

    LOAD_NVML(nvml, "nvmlInit_v2", nvmlInit_fn, &nvmlInit);
    LOAD_NVML(nvml, "nvmlDeviceGetCount_v2", nvmlDeviceGetCount_fn,
              &nvmlDeviceGetCount);
    LOAD_NVML(nvml, "nvmlDeviceGetHandleByIndex_v2",
              nvmlDeviceGetHandleByIndex_fn, &nvmlDeviceGetHandleByIndex);
    LOAD_NVML(nvml, "nvmlDeviceGetName", nvmlDeviceGetName_fn,
              &nvmlDeviceGetName);
    LOAD_NVML(nvml, "nvmlShutdown", nvmlShutdown_fn, &nvmlShutdown);

    int result = 1;
    int initialized = 0;
    unsigned int device_count = 0;
    nvmlDevice_t device = NULL;
    char device_name[128] = {0};

    if (nvmlInit() != NVML_SUCCESS) {
        result = fail("init");
        goto cleanup;
    }
    initialized = 1;
    if (nvmlDeviceGetCount(&device_count) != NVML_SUCCESS || device_count != 1) {
        result = fail("device_count");
        goto cleanup;
    }
    if (nvmlDeviceGetHandleByIndex(0, &device) != NVML_SUCCESS) {
        result = fail("device_handle");
        goto cleanup;
    }
    if (nvmlDeviceGetName(device, device_name, sizeof(device_name)) !=
        NVML_SUCCESS) {
        result = fail("device_name");
        goto cleanup;
    }
    if (strncmp(device_name, "NVIDIA H100", strlen("NVIDIA H100")) != 0) {
        result = fail("h100_name");
        goto cleanup;
    }

    {
        nvmlReturn_t shutdown_status = nvmlShutdown();
        initialized = 0;
        if (shutdown_status != NVML_SUCCESS) {
            result = fail("shutdown");
            goto cleanup;
        }
    }
    result = 0;

cleanup:
    if (initialized) {
        nvmlShutdown();
    }
    dlclose(nvml);
    return result;
}
