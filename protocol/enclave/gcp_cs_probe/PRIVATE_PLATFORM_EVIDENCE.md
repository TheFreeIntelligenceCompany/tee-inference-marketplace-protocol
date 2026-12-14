# Platform evidence needed for private H100 inference

On December 14, 2026, we reviewed the [release 44 plan](private-plan-44.json) and its [two diagnostic trials](PRIVATE_TRIAL_SCOPE.md) before launch. Neither trial can establish who generated all traffic or where guest and device diagnostics go. **Keep customer conversations disabled.** A successful synthetic order can demonstrate an encrypted purchase and recovery under the tested conditions.

## What the buyer can verify

The [buyer verifier](verify.py) requires a Google signature, TDX, Secure Boot, `dbgstat=disabled-since-boot`, the production image support flags and the exact workload digest. It [pins guest version 261200](private_release.py). Google documents [the production and debug claims](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims). The [image reconstruction](image_digest/main.go) sets both [workload log redirection and memory monitoring](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/create-customize-workloads) to `never`. The buyer checks those image settings through the reviewed digest. These settings regulate specific workload outputs. They do not enumerate everything the guest kernel, launcher, driver or platform can export.

For one confidential H100, [NVIDIA’s trust model](https://docs.nvidia.com/confidential-computing/virtual-machines/threat-model) includes guest software. The [guest guide](https://docs.nvidia.com/confidential-computing/virtual-machines/deployment-guide/guest) describes a GPU reset between protected device sessions and explains how persistence can keep the device session alive. An inference child exiting, even cleanly, does not show that a device session ended. We have no observation of persistence configuration or device reset on this release.

## What the planned observations can distinguish

The [operator plan](private-plan-44-operator.json) pins buyer `e194c74` and the private scripts. This is a source review. No launch is implied.

| Observation | What it establishes if successful | What remains unknown |
| --- | --- | --- |
| VM 44, without a wallet | The buyer completes a proof, receives the exact unfunded-channel refusal and completes a second proof. | A different VM’s boot cannot serve as a traffic baseline for a purchase on VM 45. |
| VM 45, before local approval | Public controls check that the observer sees the target before the buyer creates its synthetic code. The buyer [reports the time of the local signal](private_trial.py) before funding and the [signed acknowledgment](private_client.py) that permits encrypted submission. | The buyer’s timestamp cannot tell when the worker first opened the order or started GPU processing. |
| VM 45, after the purchase and after cleanup | The observer checks the order marker against the selected outputs, including retained diagnostics. A match in seller-visible output fails the relevant privacy case. | A clean scan covers only the inspected data. A late record can describe an earlier event. |
| Network samples | The [observer](private_boot_observation.py) counts samples and nonzero values. [Minute counts](private_observation_details.py) refer to the start of selected flagged intervals. [Timing](private_boot_timing.py) compares those intervals with two startup log references. | The reports do not retain individual traffic intervals, causal process identity or packet contents. The startup references do not identify application readiness. |

In the pinned `observePair44.sh`, lines 337–345 and 373–425, all observations of one VM start at the same recorded time before creation. Each report uses its own observation cutoff. The saved windows overlap. The ready and after checks bracket authorization, payment, delivery and other operations. Subtracting the summaries cannot isolate traffic caused by inference. The [synthetic control](private_synthetic_gate.py) cannot waive the [whole-boot decision](PRIVATE_OUTBOUND.md). Unexpected activity still stops advancement. A quiet interval cannot establish who could see the conversation.

## Draft for Google Cloud Confidential Space support

**Subject — Verifying production guest diagnostics and network activity on Confidential Space 261200**

We are assessing whether a buyer can keep inference content private from a seller who administers the Google Cloud project. Our target is a production Confidential Space guest, version 261200, with Intel TDX and one H100 in single passthrough mode on `a3-highgpu-1g`. The approved workload image disables output redirection and memory usage monitoring.

1. Which authenticated release record connects the signed guest version to the shipped launcher, logging agent, kernel and GPU driver configuration? Please identify updates or project settings that can change that configuration while the version stays the same.
2. Which components can communicate from boot through shutdown, including before readiness and during interruption? Please identify each component’s destinations, purpose, permitted data and any independently verifiable record of the component responsible for a connection. Can an independent reviewer link these records to one boot and processing interval, with authenticated timestamps and a record of any collection gaps?
3. Which launcher, kernel and driver outputs can the project administrator read, retain or redirect on success, crash and eviction? Please cover the journal, serial output, cloud exports, crash reports and writable storage. What prevents those paths from carrying workload contents, and which protections depend on the administrator?

Please provide versioned references and a way for an independent reviewer to authenticate their applicability to a running guest. If a specific observation or control is unavailable, please identify that limitation.

## Draft for NVIDIA Confidential Computing support

**Subject — H100 diagnostics and GPU state across inference processes in a production TDX guest**

Our target is one H100 in confidential computing mode with single passthrough on Google Confidential Space 261200. The guest runs separate inference processes for synthetic requests. We compare the driver and VBIOS versions in the Google token and local NVIDIA appraisal. The exact versions for the pending run are TBD.

1. Which driver, firmware or management diagnostics can leave the protected environment during normal operation, a process crash or device error? Which fields can contain application memory, and which can be read by the project or infrastructure operator?
2. For successive or overlapping CUDA processes in one protected device session, what prevents a new process from reading the prior process’s allocation contents? Which protections depend on persistence mode, application cleanup or a device reset?
3. When the device moves to another guest, what establishes that teardown and memory clearing completed, including after forced interruption? Which protections can the buyer verify remotely, and which must the platform enforce?

Please give the supported driver and firmware ranges, configuration prerequisites, authoritative references and evidence an independent buyer can verify. We can provide the verified software versions separately when available.

## How to evaluate replies

Both messages are unsent drafts. Share only the relevant support text. Keep private evidence, keys, project and device identifiers, job data, raw reports and synthetic codes out of a support request.

For each reply record the issuing organization, date, authenticated reference, exact version scope, independent check and limitations. A signed inventory can establish what the vendor shipped. It cannot identify the source of a particular observed packet without a link to that operation. A documented device reset rule addresses a different boundary from two jobs within one device session.

| Evidence | Reference | Independent finding |
| --- | --- | --- |
| Guest configuration, output routes and operator access | TBD | TBD |
| Full-boot traffic attribution or independently verified enforcement | TBD | TBD |
| Driver diagnostics and isolation within one device session | TBD | TBD |
| Reset and reassignment after an interruption | TBD | TBD |

Keep a missing or inapplicable answer unresolved. Preserve earlier unexplained observations. A response from support alone grants no qualification credit. Apply the [independent review requirements](PRIVATE_REVIEW.md) to the exact build and session before changing any claim.
