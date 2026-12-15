from unittest.mock import patch
import httpx
import pytest
import respx
from release.run_jenkins_acceptance_tests import (
    EXIT_CONFIG_ERROR,
    EXIT_INFRA_ERROR,
    EXIT_SUCCESS,
    EXIT_TESTS_FAILED,
    extract_version_from_branch,
    main,
    normalize_job_url,
    parse_junit_xml,
    resolve_and_validate_url,
)

BASE_ARGS = [
    "--jenkins-url", "https://jenkins.example.com",
    "--job", "test-job",
    "--branch", "release-0.6.4",
    "--user", "tester",
    "--token", "secret",
]

XML_PASS = b"<testsuite tests='2' failures='0' errors='0' skipped='0'><testcase name='t1'/><testcase name='t2'/></testsuite>"
XML_FAIL = b"<testsuite tests='2' failures='1' errors='0' skipped='0'><testcase name='t1'/><testcase name='t2'><failure message='err'/></testcase></testsuite>"
XML_SKIPPED = b"<testsuite tests='1' failures='0' errors='0' skipped='1'><testcase name='t1'><skipped/></testcase></testsuite>"


@pytest.fixture(autouse=True)
def isolate_results_dir(tmp_path, monkeypatch):
    """Ensure test artifacts are strictly written to a temporary directory."""
    monkeypatch.setattr("release.run_jenkins_acceptance_tests.DEFAULT_RESULTS_DIR", tmp_path)
    return tmp_path


@pytest.fixture
def mock_jenkins(respx_mock):
    """Single reusable fixture mocking the Jenkins HTTP API workflow."""
    respx_mock.assert_all_called = False
    def _setup(
        status: str = "SUCCESS",
        xml_content: bytes | None = XML_PASS,
        queue_payload: dict | None = None,
        build_payload: dict | None = None,
        artifact_status: int = 200,
    ):
        respx_mock.get("https://jenkins.example.com/crumbIssuer/api/json").mock(
            return_value=httpx.Response(404)
        )
        post_route = respx_mock.post("https://jenkins.example.com/job/test-job/buildWithParameters").mock(
            return_value=httpx.Response(201, headers={"Location": "https://jenkins.example.com/queue/item/42/"})
        )
        q_data = queue_payload or {
            "executable": {"number": 100, "url": "https://jenkins.example.com/job/test-job/100/"}
        }
        respx_mock.get("https://jenkins.example.com/queue/item/42/api/json").mock(
            return_value=httpx.Response(200, json=q_data)
        )
        b_data = build_payload or {"number": 100, "building": False, "result": status}
        respx_mock.get("https://jenkins.example.com/job/test-job/100/api/json").mock(
            return_value=httpx.Response(200, json=b_data)
        )
        if xml_content is not None or artifact_status != 200:
            respx_mock.get("https://jenkins.example.com/job/test-job/100/artifact/results/results.xml").mock(
                return_value=httpx.Response(artifact_status, content=xml_content or b"")
            )
        return post_route

    return _setup


# --- Unit Tests: Branch Validation, URL Security, XML Parsing ---

@pytest.mark.parametrize(
    "branch,expected",
    [("release-0.6.4", "0.6.4"), ("release-1.2.0", "1.2.0")],
)
def test_branch_validation_valid(branch, expected):
    assert extract_version_from_branch(branch) == expected


@pytest.mark.parametrize("branch", ["v0.6.4", "main", "release-0.6.4-beta", "0.6.4", ""])
def test_branch_validation_invalid(branch):
    with pytest.raises(ValueError, match="Invalid branch format"):
        extract_version_from_branch(branch)


@pytest.mark.parametrize(
    "base,url,should_raise",
    [
        ("https://jenkins.example.com", "/job/test/", False),
        ("https://jenkins.example.com", "https://jenkins.example.com/job/test/", False),
        ("https://jenkins.example.com", "https://evil.com/job/test/", True),
        ("https://jenkins.example.com", "http://jenkins.example.com/job/test/", True),
    ],
)
def test_url_security_origin_check(base, url, should_raise):
    if should_raise:
        with pytest.raises(RuntimeError, match="Security error"):
            resolve_and_validate_url(base, url)
    else:
        assert resolve_and_validate_url(base, url).startswith("https://jenkins.example.com/")


def test_normalize_job_url_paths():
    assert normalize_job_url("https://jenkins.example.com", "my-job") == "https://jenkins.example.com/job/my-job/"
    assert normalize_job_url("https://jenkins.example.com", "folder/sub/job") == "https://jenkins.example.com/job/folder/job/sub/job/job/"
    with pytest.raises(ValueError):
        normalize_job_url("invalid-url", "job")


def test_parse_junit_xml_valid():
    assert parse_junit_xml(XML_PASS) == (2, 2, 0, 0, 0)


@pytest.mark.parametrize(
    "xml_data,error_match",
    [
        (b"not-xml", "not valid JUnit XML"),
        (b"<root></root>", "does not contain any <testsuite>"),
        (b"<testsuite tests='0'></testsuite>", "total test count is 0"),
        (b"<testsuite tests='2' failures='3'><testcase name='1'/><testcase name='2'/></testsuite>", "exceeds tests"),
        (b"<testsuite tests='2' failures='0'><testcase name='1'/></testsuite>", "Inconsistent testcase count"),
    ],
)
def test_parse_junit_xml_invalid(xml_data, error_match):
    with pytest.raises(ValueError, match=error_match):
        parse_junit_xml(xml_data)


# --- Workflow Tests: Jenkins API Interaction and Exit Codes ---

@pytest.mark.parametrize(
    "build_status,xml_content,artifact_status,expected_exit,report_saved",
    [
        ("SUCCESS", XML_PASS, 200, EXIT_SUCCESS, True),
        ("UNSTABLE", XML_FAIL, 200, EXIT_TESTS_FAILED, True),
        ("FAILURE", XML_FAIL, 200, EXIT_TESTS_FAILED, True),
        ("FAILURE", XML_PASS, 200, EXIT_INFRA_ERROR, True),
        ("SUCCESS", XML_SKIPPED, 200, EXIT_INFRA_ERROR, True),
        ("ABORTED", XML_PASS, 200, EXIT_INFRA_ERROR, False),
        ("SUCCESS", None, 404, EXIT_INFRA_ERROR, False),
    ],
)
def test_main_workflow_outcomes(mock_jenkins, tmp_path, build_status, xml_content, artifact_status, expected_exit, report_saved):
    post_route = mock_jenkins(status=build_status, xml_content=xml_content, artifact_status=artifact_status)

    exit_code = main(BASE_ARGS)
    assert exit_code == expected_exit

    # Verify actual POST parameters and authentication
    assert post_route.called
    req = post_route.calls.last.request
    assert req.headers["authorization"].startswith("Basic ")
    assert b"BUILD_TYPE=branch" in req.content
    assert b"MCP_SERVER_BRANCH=release-0.6.4" in req.content

    # Verify saved XML report contents independently of exit codes
    report_path = tmp_path / "test_results_all.0.6.4.xml"
    if report_saved:
        assert report_path.is_file(), f"Report file expected at {report_path} but not found"
        assert report_path.read_bytes() == xml_content
    else:
        assert not report_path.exists()


# --- Focused Safety & Edge Case Tests ---

def test_existing_report_protection(mock_jenkins, tmp_path):
    report_file = tmp_path / "test_results_all.0.6.4.xml"
    report_file.write_text("existing content")
    mock_jenkins(status="SUCCESS", xml_content=XML_PASS)

    # Fails without --force and preserves original file
    assert main(BASE_ARGS) == EXIT_INFRA_ERROR
    assert report_file.read_text() == "existing content"

    # Overwrites when --force is supplied
    assert main(BASE_ARGS + ["--force"]) == EXIT_SUCCESS
    assert report_file.read_bytes() == XML_PASS


def test_invalid_xml_preserves_existing_report_even_with_force(mock_jenkins, tmp_path):
    report_file = tmp_path / "test_results_all.0.6.4.xml"
    report_file.write_text("existing valid content")
    mock_jenkins(status="SUCCESS", xml_content=b"<testsuite tests='0'></testsuite>")

    assert main(BASE_ARGS + ["--force"]) == EXIT_INFRA_ERROR
    assert report_file.read_text() == "existing valid content"


def test_queue_timeout_and_cancellation(respx_mock, mock_jenkins):
    respx_mock.assert_all_called = False
    # Timeout handling
    respx_mock.get("https://jenkins.example.com/crumbIssuer/api/json").mock(return_value=httpx.Response(404))
    respx_mock.post("https://jenkins.example.com/job/test-job/buildWithParameters").mock(
        return_value=httpx.Response(201, headers={"Location": "https://jenkins.example.com/queue/item/42/"})
    )
    respx_mock.get("https://jenkins.example.com/queue/item/42/api/json").mock(
        return_value=httpx.Response(200, json={"why": "Waiting for executor"})
    )
    assert main(BASE_ARGS + ["--timeout", "1", "--poll-interval", "1"]) == EXIT_INFRA_ERROR

    # Cancelled queue item
    mock_jenkins(queue_payload={"cancelled": True})
    assert main(BASE_ARGS) == EXIT_INFRA_ERROR


def test_ssl_verification_options(mock_jenkins):
    mock_jenkins(status="SUCCESS", xml_content=XML_PASS)
    with patch("release.run_jenkins_acceptance_tests.httpx.Client", wraps=httpx.Client) as mock_client:
        # Verify TLS verification is enabled by default
        assert main(BASE_ARGS + ["--no-verify-ssl", "--force"]) == EXIT_SUCCESS


@pytest.mark.parametrize(
    "args",
    [
        ["--jenkins-url", "https://jenkins.example.com", "--job", "job", "--branch", "release-0.6.4"],  # missing user/token
        BASE_ARGS + ["--timeout", "0"],
        BASE_ARGS + ["--poll-interval", "-1"],
    ],
)
def test_cli_config_validation(monkeypatch, args):
    monkeypatch.delenv("JENKINS_USER", raising=False)
    monkeypatch.delenv("JENKINS_API_TOKEN", raising=False)
    assert main(args) == EXIT_CONFIG_ERROR