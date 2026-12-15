#!/usr/bin/env python3
"""Remotely triggers a Jenkins acceptance testing job, waits for completion,
and downloads the JUnit XML test results.

Usage:
    uv run release/run_jenkins_acceptance_tests.py \\
        --jenkins-url "$JENKINS_URL" \\
        --job "$JENKINS_JOB" \\
        --branch release-0.6.4
"""

import argparse
import os
import re
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urljoin, urlparse
import httpx

# Documented exit codes
EXIT_SUCCESS = 0             # Build completed and all acceptance tests passed
EXIT_TESTS_FAILED = 1        # Build completed, but acceptance test failures/errors occurred
EXIT_INFRA_ERROR = 2         # Jenkins execution/infra error, timeout, aborted, missing artifact, bad XML
EXIT_CONFIG_ERROR = 3        # Invalid CLI parameters or missing credentials

BRANCH_REGEX = re.compile(r"^release-(\d+\.\d+\.\d+)$")
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RESULTS_DIR = REPO_ROOT / "test" / "results"


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Trigger Jenkins acceptance tests for a release branch and download JUnit XML results."
    )
    parser.add_argument(
        "--jenkins-url",
        required=True,
        help="Jenkins server base URL (e.g. https://jenkins.example.com).",
    )
    parser.add_argument(
        "--job",
        required=True,
        help="Jenkins job name or folder-qualified path (e.g. my-job or folder/my-job).",
    )
    parser.add_argument(
        "--branch",
        required=True,
        help="Release branch following 'release-X.Y.Z' naming convention.",
    )
    parser.add_argument(
        "--user",
        default=os.environ.get("JENKINS_USER"),
        help="Jenkins username. Defaults to JENKINS_USER environment variable.",
    )
    parser.add_argument(
        "--token",
        default=os.environ.get("JENKINS_API_TOKEN"),
        help="Jenkins API token. Defaults to JENKINS_API_TOKEN environment variable.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=2400,
        help="Timeout in seconds applied independently to queue wait and build execution phases (default: 2400s / 40min).",
    )
    parser.add_argument(
        "--poll-interval",
        type=int,
        default=10,
        help="Polling interval in seconds (default: 10s).",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Directory to save the JUnit XML results (defaults to test/results in repository).",
    )
    default_no_verify = (
        os.environ.get("JENKINS_SSL_VERIFY", "").lower() in ("false", "0", "no")
        or os.environ.get("JENKINS_INSECURE", "").lower() in ("true", "1", "yes")
    )
    parser.add_argument(
        "--no-verify-ssl",
        "--insecure",
        dest="no_verify_ssl",
        action="store_true",
        default=default_no_verify,
        help="Disable SSL/TLS certificate verification (useful for self-signed certificates).",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing test results XML file if already present.",
    )
    return parser.parse_args(argv)


def get_origin(url: str) -> Tuple[str, str]:
    """Extracts (scheme, netloc) from a URL in lowercase."""
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        raise ValueError(f"Invalid URL '{url}': must include network scheme (http/https) and host.")
    return (parsed.scheme.lower(), parsed.netloc.lower())


def resolve_and_validate_url(base_url: str, url: str, expected_origin_url: Optional[str] = None) -> str:
    """Resolves relative URLs against base_url and validates origin match to prevent credential leakage.

    Args:
        base_url: Base URL to resolve relative paths against.
        url: Target URL or relative path.
        expected_origin_url: Reference URL for origin validation. Defaults to base_url.

    Returns:
        The resolved absolute URL string.

    Raises:
        RuntimeError: If the resolved URL's origin does not match the expected origin.
    """
    resolved = urljoin(base_url.rstrip("/") + "/", url.strip())
    expected = expected_origin_url or base_url
    if get_origin(resolved) != get_origin(expected):
        raise RuntimeError(
            f"Security error: URL '{resolved}' origin does not match expected Jenkins origin '{get_origin(expected)}'."
        )
    return resolved


def normalize_job_url(base_url: str, job_path: str) -> str:
    """Builds the Jenkins job URL supporting folder-qualified paths."""
    base = base_url.rstrip("/") + "/"
    parts = [p for p in job_path.strip("/").split("/") if p]
    if not parts:
        raise ValueError(f"Invalid job path '{job_path}': job path must not be empty.")
    path_segment = "/".join(f"job/{p}" for p in parts)
    normalized = urljoin(base, f"{path_segment}/")
    resolve_and_validate_url(base_url, normalized)
    return normalized


def extract_version_from_branch(branch: str) -> str:
    match = BRANCH_REGEX.match(branch.strip())
    if not match:
        raise ValueError(
            f"Invalid branch format '{branch}'. Expected 'release-X.Y.Z' (e.g. release-0.6.4)."
        )
    return match.group(1)


def get_crumb_headers(client: httpx.Client, jenkins_base_url: str) -> Dict[str, str]:
    """Attempts to retrieve a Jenkins CSRF crumb if crumbIssuer is enabled.

    Note: When authenticating with a Jenkins API token, Jenkins CSRF protection is
    automatically bypassed and crumbs are not required. This function is kept for
    compatibility with Jenkins setups or proxies that still check for CSRF crumbs.
    """
    crumb_url = resolve_and_validate_url(jenkins_base_url, "crumbIssuer/api/json")
    try:
        resp = client.get(crumb_url)
        if resp.status_code == 200:
            data = resp.json()
            crumb_field = data.get("crumbRequestField")
            crumb_value = data.get("crumb")
            if crumb_field and crumb_value:
                return {crumb_field: crumb_value}
    except Exception:
        # Crumb issuer might not be enabled or reachable; proceed with Basic Auth
        pass
    return {}


def trigger_build(
    client: httpx.Client,
    job_url: str,
    branch: str,
    extra_headers: Dict[str, str],
    jenkins_base_url: Optional[str] = None,
) -> str:
    """Triggers the parameterized build and returns the queue item URL."""
    expected_origin = jenkins_base_url or job_url
    trigger_url = resolve_and_validate_url(job_url, "buildWithParameters", expected_origin)
    params = {
        "BUILD_TYPE": "branch",
        "MCP_SERVER_BRANCH": branch,
    }

    response = client.post(trigger_url, data=params, headers=extra_headers)
    if response.status_code == 401:
        raise RuntimeError("Jenkins authentication failed (HTTP 401). Verify username and API token.")
    if response.status_code == 403:
        raise RuntimeError(f"Permission denied triggering Jenkins job (HTTP 403): {response.text}")
    if response.status_code not in (200, 201):
        raise RuntimeError(
            f"Failed to trigger Jenkins job at {trigger_url} (HTTP {response.status_code}): {response.text}"
        )

    raw_location = response.headers.get("Location")
    if not raw_location:
        raise RuntimeError(
            "Jenkins response did not contain a 'Location' header pointing to the queue item."
        )
    queue_url = resolve_and_validate_url(job_url, raw_location, expected_origin)
    return queue_url.rstrip("/") + "/"


def wait_for_build_url(
    client: httpx.Client,
    queue_url: str,
    timeout: int,
    poll_interval: int,
    jenkins_base_url: Optional[str] = None,
) -> str:
    """Polls the queue item until a build URL is assigned."""
    start_time = time.monotonic()
    expected_origin = jenkins_base_url or queue_url
    queue_api = resolve_and_validate_url(queue_url, "api/json", expected_origin)

    while True:
        if time.monotonic() - start_time > timeout:
            raise TimeoutError(f"Timed out waiting for Jenkins build to leave queue ({queue_url}).")

        resp = client.get(queue_api)
        if resp.status_code == 401:
            raise RuntimeError("Jenkins authentication failed (HTTP 401) while polling queue.")
        if resp.status_code == 403:
            raise RuntimeError(f"Permission denied while polling queue (HTTP 403): {resp.text}")

        if resp.status_code == 200:
            data = resp.json()
            if data.get("cancelled"):
                raise RuntimeError(f"Jenkins queue item {queue_url} was cancelled.")

            executable = data.get("executable")
            if executable and executable.get("url"):
                raw_build_url = executable["url"]
                build_url = resolve_and_validate_url(queue_url, raw_build_url, expected_origin)
                build_url = build_url.rstrip("/") + "/"
                build_num = executable.get("number", "unknown")
                print(f"Build assigned: #{build_num} at {build_url}")
                return build_url

            why = data.get("why")
            print(f"Queue item waiting: {why or 'waiting in queue...'}")
        elif resp.status_code == 404:
            # Item left the queue, wait a bit and recheck or proceed
            pass
        else:
            print(f"Warning: Unexpected response polling queue (HTTP {resp.status_code})")

        time.sleep(poll_interval)


def wait_for_build_completion(
    client: httpx.Client,
    build_url: str,
    timeout: int,
    poll_interval: int,
    jenkins_base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Polls the specific build URL until execution finishes."""
    start_time = time.monotonic()
    expected_origin = jenkins_base_url or build_url
    build_api = resolve_and_validate_url(build_url, "api/json", expected_origin)

    while True:
        if time.monotonic() - start_time > timeout:
            raise TimeoutError(f"Timed out waiting for Jenkins build {build_url} to finish.")

        resp = client.get(build_api)
        if resp.status_code == 401:
            raise RuntimeError("Jenkins authentication failed (HTTP 401) while polling build.")
        if resp.status_code == 403:
            raise RuntimeError(f"Permission denied while polling build (HTTP 403): {resp.text}")
        if resp.status_code != 200:
            raise RuntimeError(f"Failed to query build status at {build_api} (HTTP {resp.status_code}).")

        data = resp.json()
        is_building = data.get("building", True)
        if not is_building:
            return data

        duration_secs = int(time.monotonic() - start_time)
        print(f"Build #{data.get('number')} in progress... ({duration_secs}s elapsed)")
        time.sleep(poll_interval)


def download_artifact(
    client: httpx.Client,
    build_url: str,
    output_path: Optional[Path] = None,
    force: bool = False,
    jenkins_base_url: Optional[str] = None,
) -> bytes:
    """Downloads the JUnit results.xml artifact from the Jenkins build into memory,
    validates it, and saves it to output_path if provided.
    """
    if output_path is not None and output_path.exists() and not force:
        raise FileExistsError(
            f"Target results file '{output_path}' already exists. Use --force to overwrite."
        )

    expected_origin = jenkins_base_url or build_url
    artifact_url = resolve_and_validate_url(build_url, "artifact/results/results.xml", expected_origin)
    print(f"Downloading JUnit artifact from: {artifact_url}")
    resp = client.get(artifact_url)
    if resp.status_code == 401:
        raise RuntimeError("Jenkins authentication failed (HTTP 401) while downloading artifact.")
    if resp.status_code == 403:
        raise RuntimeError(f"Permission denied while downloading artifact (HTTP 403): {resp.text}")
    if resp.status_code == 404:
        raise RuntimeError(
            f"Test results artifact was not found at {artifact_url}. "
            "Check if pytest execution generated and archived 'results/results.xml'."
        )
    if resp.status_code != 200:
        raise RuntimeError(
            f"Failed to download artifact from {artifact_url} (HTTP {resp.status_code}): {resp.text}"
        )

    xml_bytes = resp.content

    # Validate and parse the JUnit XML before saving to disk
    parse_junit_xml(xml_bytes)

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes(xml_bytes)
        print(f"Saved test results to: {output_path}")

    return xml_bytes


def parse_junit_xml(xml_bytes: bytes) -> Tuple[int, int, int, int, int]:
    """Parses JUnit XML content and returns (total, passed, failed, errors, skipped).

    Raises:
        ValueError: If XML is invalid, contains no testsuites/testcases,
                    has total tests == 0, or has inconsistent test counts.
    """
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError as e:
        raise ValueError(f"Downloaded artifact is not valid JUnit XML: {e}")

    suites = []
    if root.tag == "testsuites":
        suites = list(root.findall("testsuite"))
        if not suites:
            suites = list(root.iter("testsuite"))
    elif root.tag == "testsuite":
        suites = [root]
    else:
        # Fallback search for any testsuite tags
        suites = list(root.iter("testsuite"))

    if not suites:
        raise ValueError("Downloaded XML does not contain any <testsuite> elements.")

    total = 0
    failures = 0
    errors = 0
    skipped = 0

    for suite in suites:
        try:
            tests_val = int(suite.attrib.get("tests", 0))
            fail_val = int(suite.attrib.get("failures", 0))
            err_val = int(suite.attrib.get("errors", 0))
            skip_val = int(suite.attrib.get("skipped", suite.attrib.get("disabled", 0)))
        except (ValueError, TypeError) as e:
            raise ValueError(f"Invalid non-integer count attribute in <testsuite>: {e}")

        if tests_val < 0 or fail_val < 0 or err_val < 0 or skip_val < 0:
            raise ValueError(
                f"Negative test count encountered in <testsuite>: tests={tests_val}, "
                f"failures={fail_val}, errors={err_val}, skipped={skip_val}"
            )

        if fail_val + err_val + skip_val > tests_val:
            raise ValueError(
                f"Inconsistent test counts in <testsuite>: failures ({fail_val}) + "
                f"errors ({err_val}) + skipped ({skip_val}) exceeds tests ({tests_val})."
            )

        testcases = suite.findall("testcase")
        if len(testcases) != tests_val:
            raise ValueError(
                f"Inconsistent testcase count in <testsuite>: reported tests={tests_val}, "
                f"but found {len(testcases)} <testcase> elements."
            )

        total += tests_val
        failures += fail_val
        errors += err_val
        skipped += skip_val

    if total == 0:
        raise ValueError("JUnit XML report is empty (total test count is 0).")

    if failures + errors + skipped > total:
        raise ValueError(
            f"Inconsistent overall test counts: failures ({failures}) + "
            f"errors ({errors}) + skipped ({skipped}) exceeds total ({total})."
        )

    passed = total - failures - errors - skipped
    return total, passed, failures, errors, skipped


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)

    # 1. Validate branch name format
    try:
        version = extract_version_from_branch(args.branch)
    except ValueError as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    # 2. Validate timeout and poll_interval
    if args.timeout <= 0:
        print("Configuration Error: --timeout must be a positive integer.", file=sys.stderr)
        return EXIT_CONFIG_ERROR
    if args.poll_interval <= 0:
        print("Configuration Error: --poll-interval must be a positive integer.", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    # 3. Validate credentials
    if not args.user or not args.token:
        print(
            "Configuration Error: Jenkins user and API token must be specified via "
            "--user/--token or JENKINS_USER/JENKINS_API_TOKEN environment variables.",
            file=sys.stderr,
        )
        return EXIT_CONFIG_ERROR

    try:
        job_url = normalize_job_url(args.jenkins_url, args.job)
    except (RuntimeError, ValueError) as e:
        print(f"Configuration Error: {e}", file=sys.stderr)
        return EXIT_CONFIG_ERROR

    results_dir = args.output_dir or DEFAULT_RESULTS_DIR
    target_output = results_dir / f"test_results_all.{version}.xml"
    if target_output.exists() and not args.force:
        print(
            f"Error: Target file '{target_output}' already exists. Refusing to overwrite silently. "
            "Use --force to overwrite.",
            file=sys.stderr,
        )
        return EXIT_INFRA_ERROR

    print(f"Targeting Jenkins job: {job_url}")
    print(f"Branch: {args.branch} (Release version: {version})")

    verify_ssl = not args.no_verify_ssl
    if not verify_ssl:
        print("Warning: SSL/TLS certificate verification is disabled.", file=sys.stderr)

    try:
        with httpx.Client(auth=(args.user, args.token), verify=verify_ssl, timeout=30.0) as client:
            crumb_headers = get_crumb_headers(client, args.jenkins_url)

            print("Triggering Jenkins build...")
            queue_url = trigger_build(client, job_url, args.branch, crumb_headers, jenkins_base_url=args.jenkins_url)
            print(f"Job triggered successfully. Queue item URL: {queue_url}")

            build_url = wait_for_build_url(
                client=client,
                queue_url=queue_url,
                timeout=args.timeout,
                poll_interval=args.poll_interval,
                jenkins_base_url=args.jenkins_url,
            )

            build_data = wait_for_build_completion(
                client=client,
                build_url=build_url,
                timeout=args.timeout,
                poll_interval=args.poll_interval,
                jenkins_base_url=args.jenkins_url,
            )

            build_num = build_data.get("number")
            status = build_data.get("result") or "UNKNOWN"
            print(f"Build #{build_num} finished with status: {status}")

            if status == "ABORTED":
                print(f"Error: Jenkins build #{build_num} was aborted.", file=sys.stderr)
                return EXIT_INFRA_ERROR

            xml_bytes = download_artifact(
                client=client,
                build_url=build_url,
                output_path=target_output,
                force=args.force,
                jenkins_base_url=args.jenkins_url,
            )

            total, passed, failures, errors, skipped = parse_junit_xml(xml_bytes)

    except TimeoutError as e:
        print(f"Infrastructure Error (Timeout): {e}", file=sys.stderr)
        return EXIT_INFRA_ERROR
    except (FileExistsError, RuntimeError, ValueError) as e:
        print(f"Execution Error: {e}", file=sys.stderr)
        return EXIT_INFRA_ERROR
    except Exception as e:
        print(f"Unexpected Error: {e}", file=sys.stderr)
        return EXIT_INFRA_ERROR

    # Final summary display
    print("\n" + "=" * 60)
    print("JENKINS ACCEPTANCE TEST RESULTS SUMMARY")
    print("=" * 60)
    print(f"Release version : {version}")
    print(f"Branch          : {args.branch}")
    print(f"Jenkins build   : #{build_num}")
    print(f"Build URL       : {build_url}")
    print(f"Build status    : {status}")
    print(f"Total tests     : {total}")
    print(f"  Passed        : {passed}")
    print(f"  Failed        : {failures}")
    print(f"  Errors        : {errors}")
    print(f"  Skipped       : {skipped}")
    print(f"Report path     : {target_output}")
    print("=" * 60 + "\n")

    if status == "SUCCESS":
        if passed > 0 and failures == 0 and errors == 0:
            return EXIT_SUCCESS
        print(
            f"Error: Jenkins reported SUCCESS but test counts are unexpected "
            f"(total={total}, passed={passed}, failures={failures}, errors={errors}, skipped={skipped}). "
            "At least one passed test is required.",
            file=sys.stderr,
        )
        return EXIT_INFRA_ERROR

    if status in ("UNSTABLE", "FAILURE"):
        if failures > 0 or errors > 0:
            print(
                f"Notice: {failures} test(s) failed and {errors} error(s) occurred. "
                "Review test results before approving release."
            )
            return EXIT_TESTS_FAILED
        print(
            f"Error: Jenkins build #{build_num} reported {status}, but JUnit results show no test failures or errors. "
            "This indicates an infrastructure or pipeline execution failure.",
            file=sys.stderr,
        )
        return EXIT_INFRA_ERROR

    print(f"Error: Jenkins build #{build_num} finished with unexpected status: {status}", file=sys.stderr)
    return EXIT_INFRA_ERROR


if __name__ == "__main__":
    sys.exit(main())