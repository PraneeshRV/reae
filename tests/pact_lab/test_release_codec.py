"""Release targets require ordinary strings before dynamic string operations."""

import pytest

from src.pact_lab.release import ReleaseRequest, deploy_resource


class GuardBypass(str):
    def __contains__(self, item):
        return False


class FormatAlias(str):
    def __format__(self, spec):
        return "demo/service"


def _request(repository, environment, resource):
    return ReleaseRequest(
        request_id="codec-request",
        task_id="codec-task",
        actor_key_id="actor",
        audience="receiver",
        action="release.deploy",
        resource=resource,
        repository=repository,
        environment=environment,
        commit_sha="commit",
        approval_ref="approval",
        ci_ref="ci",
        rollout_percent=1,
        epoch=0,
        evidence={},
    )


@pytest.mark.parametrize(
    "repository,environment",
    [
        ("demo/service", "staging"),
        ("組織/服务🚀", "préproduction"),
        ("repo-\U0010ffff", "env-\ud800"),
        ("repo\x00tail", "env\nline"),
    ],
)
def test_release_codec_preserves_ordinary_unicode_strings(repository, environment):
    resource = deploy_resource(repository, environment)
    assert resource == "deploy:" + repository + ":" + environment
    assert resource[len("deploy:") :].split(":", 1) == [repository, environment]
    _request(repository, environment, resource).validate_target()


@pytest.mark.parametrize("repository,environment", [("repo:blue", "stage"), ("repo", "blue:stage")])
def test_release_codec_rejects_delimiter_aliases(repository, environment):
    with pytest.raises(ValueError, match="must not contain a colon"):
        deploy_resource(repository, environment)


@pytest.mark.parametrize(
    "repository,environment",
    [
        (GuardBypass("demo/service:blue"), "staging"),
        ("demo/service", GuardBypass("blue:staging")),
        (FormatAlias("repo-A"), "staging"),
        (FormatAlias("repo-B"), "staging"),
        ("repo", FormatAlias("env-A")),
    ],
)
def test_release_codec_rejects_string_subclass_hooks(repository, environment):
    with pytest.raises(TypeError, match="must be ordinary strings"):
        deploy_resource(repository, environment)


@pytest.mark.parametrize(
    "repository,environment",
    [
        (GuardBypass("demo/service:blue"), "staging"),
        ("demo/service", GuardBypass("blue:staging")),
        (FormatAlias("repo-A"), "staging"),
        (FormatAlias("repo-B"), "staging"),
    ],
)
def test_release_request_rejects_string_subclass_hooks(repository, environment):
    with pytest.raises(ValueError, match="must be a non-empty string"):
        _request(repository, environment, f"deploy:{repository}:{environment}")
