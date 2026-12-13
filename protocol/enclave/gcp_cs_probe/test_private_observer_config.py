import copy

import pytest

from private_observer_config import review_routing


PROJECT = "sample-project"
INSTANCE = "123456789"


def _policy(*bindings):
    return {"version": 3, "bindings": list(bindings), "etag": "AQAB"}


def _binding(role="roles/logging.viewer", members=("serviceAccount:observer@example.iam.gserviceaccount.com",)):
    return {"role": role, "members": list(members)}


def _view(name, filter_=""):
    return {"name": name, "filter": filter_}


def _snapshot(*, parent_present=False):
    required_bucket = "projects/sample-project/locations/global/buckets/_Required"
    default_bucket = "projects/sample-project/locations/global/buckets/_Default"
    return {
        "project": PROJECT,
        "instance": INSTANCE,
        "parent_present": parent_present,
        "sinks": {
            "sinks": [
                {"name": "_Required", "destination": "logging.googleapis.com/" + required_bucket,
                 "exclusions": [], "disabled": False},
                {"name": "_Default", "destination": "logging.googleapis.com/" + default_bucket,
                 "exclusions": [], "disabled": False},
            ]
        },
        "buckets": {
            "buckets": [
                {"name": required_bucket, "lifecycleState": "ACTIVE", "retentionDays": 400},
                {"name": default_bucket, "lifecycleState": "ACTIVE", "retentionDays": 30},
            ]
        },
        "views": {
            "_Required": {"views": [_view(required_bucket + "/views/_AllLogs")]},
            "_Default": {"views": [
                _view(default_bucket + "/views/_AllLogs"),
                _view(default_bucket + "/views/_Default", 'NOT log_id("cloudaudit.googleapis.com/data_access")'),
            ]},
        },
        "links": {"_Required": {"links": []}, "_Default": {"links": []}},
        "project_iam": _policy(_binding()),
        "view_iam": {
            required_bucket + "/views/_AllLogs": _policy(_binding("roles/logging.viewAccessor")),
            default_bucket + "/views/_AllLogs": _policy(_binding("roles/logging.viewAccessor")),
            default_bucket + "/views/_Default": _policy(_binding("roles/logging.viewAccessor")),
        },
    }


def test_accepts_unchanged_project_routing_and_reports_parent_scope_limit():
    before = _snapshot(parent_present=True)
    after = copy.deepcopy(before)

    result = review_routing(before=before, after=after, project=PROJECT, instance=INSTANCE)

    assert result["routing_unchanged"] is True
    assert result["iam_unchanged"] is True
    assert result["parent_scope_unassessed"] is True
    assert result["sinks"] == 2
    assert result["buckets"] == 2
    assert result["views"] == 3
    assert result["links"] == 0


def test_accepts_authentic_sink_resource_names_and_filter_fields():
    before = _snapshot()
    for sink in before["sinks"]["sinks"]:
        sink["resourceName"] = f"projects/{PROJECT}/sinks/{sink['name']}"
        sink["filter"] = ""
    after = copy.deepcopy(before)

    result = review_routing(before=before, after=after, project=PROJECT, instance=INSTANCE)

    assert result["routing_unchanged"] is True


@pytest.mark.parametrize("resource_name", [
    "projects/other-project/sinks/_Required",
    "projects/sample-project/sinks/_Default",
    "projects/sample-project/sinks/",
    None,
    "folders/123/sinks/_Required",
])
def test_rejects_nonproject_or_mismatched_sink_resource_names(resource_name):
    before = _snapshot()
    before["sinks"]["sinks"][0]["resourceName"] = resource_name
    after = copy.deepcopy(before)

    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=after, project=PROJECT, instance=INSTANCE)


def test_rejects_incomplete_list_page():
    before = _snapshot()
    before["sinks"]["nextPageToken"] = "more"
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)


def test_rejects_custom_sink_or_exclusion():
    before = _snapshot()
    before["sinks"]["sinks"][1]["exclusions"] = [{"name": "hidden", "filter": "resource.type=\"gce_instance\""}]
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)


def test_rejects_nonstandard_bucket_or_link():
    before = _snapshot()
    before["buckets"]["buckets"].append({"name": "projects/sample-project/locations/us/buckets/extra"})
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)

    before = _snapshot()
    before["links"]["_Default"]["links"].append({"name": "linked-dataset"})
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)


def test_rejects_custom_view_and_public_iam_grant():
    before = _snapshot()
    before["views"]["_Required"]["views"].append(
        _view("projects/sample-project/locations/global/buckets/_Required/views/custom")
    )
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)


@pytest.mark.parametrize("policy", [
    {},
    {"bindings": []},
    {"bindings": [{"members": ["serviceAccount:reader@example.test"]}]},
    {"bindings": [{"role": "roles/logging.viewer"}]},
    {"bindings": [{"role": "", "members": ["serviceAccount:reader@example.test"]}]},
    {"bindings": [{"role": "roles/logging.viewer", "members": []}]},
    {"bindings": [{"role": "roles/logging.viewer", "members": [""]}]},
])
def test_rejects_missing_or_empty_project_iam_binding_fields(policy):
    before = _snapshot()
    before["project_iam"] = policy
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=before, project=PROJECT, instance=INSTANCE)


def test_allows_empty_view_iam_and_rejects_null_links_null_token_and_float_retention():
    before = _snapshot()
    before["view_iam"] = {name: {} for name in before["view_iam"]}
    assert review_routing(before=before, after=copy.deepcopy(before),
                          project=PROJECT, instance=INSTANCE)["iam_unchanged"] is True

    for mutate in (
        lambda value: value["links"]["_Required"].update(links=None),
        lambda value: value["sinks"].update(nextPageToken=None),
        lambda value: value["buckets"]["buckets"][0].update(retentionDays=400.0),
    ):
        invalid = _snapshot()
        mutate(invalid)
        with pytest.raises(ValueError, match="observer config review failed"):
            review_routing(before=invalid, after=invalid, project=PROJECT, instance=INSTANCE)



@pytest.mark.parametrize("principal", ["allUsers", "allAuthenticatedUsers"])
@pytest.mark.parametrize("scope", ["project", "view"])
def test_rejects_public_grants_in_identical_before_and_after_snapshots(scope, principal):
    before = _snapshot()
    public_binding = _binding("roles/logging.viewer", members=(principal,))
    if scope == "project":
        before["project_iam"] = _policy(public_binding)
    else:
        view_name = next(iter(before["view_iam"]))
        before["view_iam"][view_name] = _policy(public_binding)
    after = copy.deepcopy(before)

    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=after, project=PROJECT, instance=INSTANCE)


@pytest.mark.parametrize("mutate", [
    lambda value: value["sinks"]["sinks"][0].update(destination="projects/other/locations/global/buckets/_Required"),
    lambda value: value["project_iam"]["bindings"][0]["members"].append("user:changed@example.com"),
])
def test_rejects_routing_or_iam_change_between_snapshots(mutate):
    before = _snapshot()
    after = copy.deepcopy(before)
    mutate(after)
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=after, project=PROJECT, instance=INSTANCE)


def test_rejects_wrong_scope_oversized_and_nonfinite_values_without_echoing_input():
    before = _snapshot()
    before["project"] = "private-project-value"
    with pytest.raises(ValueError, match="observer config review failed") as error:
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)
    assert "private-project-value" not in str(error.value)

    before = _snapshot()
    before["sinks"]["unexpected"] = float("nan")
    with pytest.raises(ValueError, match="observer config review failed"):
        review_routing(before=before, after=_snapshot(), project=PROJECT, instance=INSTANCE)
