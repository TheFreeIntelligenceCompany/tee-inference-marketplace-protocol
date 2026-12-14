from datetime import datetime, timezone

import pytest

from private_lease_window import require_lease_window


NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
EXPIRES = "2026-12-14T12:06:31Z"


def vm_record(**changes):
    vm = {
        "status": "RUNNING",
        "creationTimestamp": "2026-12-14T11:30:00Z",
        "scheduling": {
            "provisioningModel": "SPOT",
            "instanceTerminationAction": "DELETE",
            "terminationTime": "2026-12-14T12:05:00Z",
        },
    }
    for key, value in changes.items():
        vm[key] = value
    return vm


def test_accepts_bounded_spot_vm_and_matching_resource_termination():
    vm = vm_record(resourceStatus={"scheduling": {"terminationTimestamp": "2026-12-14T12:05:00.000Z"}})
    assert require_lease_window(vm, EXPIRES, now=NOW) is None


def test_accepts_equivalent_rfc3339_z_offsets_and_fractional_seconds():
    vm = vm_record(
        creationTimestamp="2026-12-14T12:30:00.123456789+01:00",
        scheduling={
            "provisioningModel": "SPOT",
            "instanceTerminationAction": "DELETE",
            "terminationTime": "2026-12-14T08:05:00.000000001-04:00",
        },
        resourceStatus={"scheduling": {"terminationTimestamp": "2026-12-14T12:05:00.000000001Z"}},
    )
    assert require_lease_window(vm, EXPIRES, now=NOW) is None


def test_accepts_inclusive_expiry_upper_bound():
    # The creation and termination caps both meet at 12:10.
    assert require_lease_window(vm_record(), "2026-12-14T12:10:00Z", now=NOW) is None


@pytest.mark.parametrize("changes", [
    {"status": "STOPPED"},
    {"status": "RUNNING", "scheduling": {"provisioningModel": "STANDARD", "instanceTerminationAction": "DELETE", "terminationTime": "2026-12-14T12:05:00Z"}},
    {"scheduling": {"provisioningModel": "SPOT", "instanceTerminationAction": "STOP", "terminationTime": "2026-12-14T12:05:00Z"}},
    {"creationTimestamp": "2026-12-14T11:30:00"},
    {"creationTimestamp": "2026-02-30T11:30:00Z"},
    {"scheduling": {"provisioningModel": "SPOT", "instanceTerminationAction": "DELETE", "terminationTime": "2026-12-14T12:05:00"}},
    {"scheduling": {"provisioningModel": "SPOT", "instanceTerminationAction": "DELETE", "terminationTime": "2026-12-14T12:05:00+24:00"}},
    {"scheduling": {"provisioningModel": "SPOT", "instanceTerminationAction": "DELETE", "terminationTime": "2026-12-14T12:05:60Z"}},
])
def test_rejects_invalid_instance_state_or_rfc3339_timestamp(changes):
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(vm_record(**changes), EXPIRES, now=NOW)


@pytest.mark.parametrize("timestamp", [
    "2026-12-14T12:04:00Z",  # inconsistent instant
    "not-a-timestamp",
    "2026-12-14T12:05:00.0000000001Z",  # more precision than GCE exposes
])
def test_rejects_invalid_optional_resource_termination_timestamp(timestamp):
    vm = vm_record(resourceStatus={"scheduling": {"terminationTimestamp": timestamp}})
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(vm, EXPIRES, now=NOW)


@pytest.mark.parametrize(("created", "terminated"), [
    ("2026-12-14T12:00:01Z", "2026-12-14T12:05:00Z"),  # creation in future
    ("2026-12-14T11:30:00Z", "2026-12-14T12:00:00Z"),  # termination at now
    ("2026-12-14T11:30:00Z", "2026-12-14T11:59:59Z"),  # termination before now
    ("2026-12-14T11:30:00Z", "2026-12-14T12:05:00.000000001Z"),  # over 35 minutes
    ("2026-12-14T11:30:00Z", "2026-12-14T11:29:59Z"),  # termination before creation
])
def test_rejects_stale_or_out_of_policy_vm_window(created, terminated):
    vm = vm_record(
        creationTimestamp=created,
        scheduling={"provisioningModel": "SPOT", "instanceTerminationAction": "DELETE", "terminationTime": terminated},
    )
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(vm, EXPIRES, now=NOW)


@pytest.mark.parametrize("expires", [
    "2026-12-14T12:06:30Z",  # termination + 90 seconds is strict
    "2026-12-14T12:05:00Z",  # expired before now
    "2026-12-14T12:10:00.000Z",  # expiry must have whole seconds and Z
    "2026-12-14T12:10:00+00:00",
    "2026-12-14T12:10:00z",
    "2026-02-30T12:10:00Z",
])
def test_rejects_malformed_or_insufficient_expiry(expires):
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(vm_record(), expires, now=NOW)


def test_rejects_expiry_after_lease_caps():
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(vm_record(), "2026-12-14T12:10:01Z", now=NOW)


def test_rejects_expiry_more_than_40_minutes_from_now():
    vm = vm_record(
        creationTimestamp="2026-12-14T12:00:00Z",
        scheduling={"provisioningModel": "SPOT", "instanceTerminationAction": "DELETE", "terminationTime": "2026-12-14T12:34:00Z"},
    )
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(vm, "2026-12-14T12:40:01Z", now=NOW)


def test_rejects_naive_now_and_malformed_vm_without_disclosing_inputs():
    bad_now = datetime(2026, 12, 14, 12)
    with pytest.raises(ValueError, match="^lease window rejected$") as error:
        require_lease_window(vm_record(name="sensitive-instance-name"), EXPIRES, now=bad_now)
    assert "sensitive-instance-name" not in str(error.value)
    with pytest.raises(ValueError, match="^lease window rejected$"):
        require_lease_window(None, EXPIRES, now=NOW)


def test_rejects_expiry_at_wrong_lexical_shape():
    for expires in (None, 12, "2026-12-14T12:06:31.000Z", "2026-12-14T12:06:31+00:00"):
        with pytest.raises(ValueError, match="^lease window rejected$"):
            require_lease_window(vm_record(), expires, now=NOW)
