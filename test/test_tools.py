import pytest
import respx
import httpx
from httpx import Response
import os
import sys
import json
from unittest.mock import MagicMock, AsyncMock, patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../src')))

os.environ.setdefault("UYUNI_SERVER", "https://mock-server.local")
os.environ.setdefault("UYUNI_USER", "mock-user")
os.environ.setdefault("UYUNI_PASS", "mock-pass")
os.environ.setdefault("UYUNI_MCP_WRITE_TOOLS_ENABLED", "true")
os.environ.setdefault("UYUNI_MCP_SSL_VERIFY", "false")

from mcp_server_uyuni import server
from mcp_server_uyuni.errors import HTTPError, AuthError, NotFoundError, UnexpectedResponse

@pytest.fixture
def mock_ctx():
    """Fixture for the MCP context."""
    ctx = MagicMock()
    ctx.info = AsyncMock()
    ctx.error = AsyncMock()
    ctx.warning = AsyncMock()
    ctx.report_progress = AsyncMock()
    ctx.get_state.return_value = "mock_token"
    ctx.session.check_client_capability.return_value = False
    return ctx

@pytest.fixture
def mock_uyuni(respx_mock):
    """Fixture to mock Uyuni API calls using respx."""
    base_url = server.CONFIG["UYUNI_SERVER"]

    respx_mock.post(f"{base_url}/rhn/manager/api/oidcLogin").mock(
        return_value=Response(200, json={"success": True, "message": "Logged in"})
    )

    return respx_mock

@pytest.mark.asyncio
async def test_list_systems(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    mock_data = [
        {"id": 1001, "name": "system1.example.com", "last_boot": "2023-01-01"},
        {"id": 1002, "name": "system2.example.com", "last_boot": "2023-01-02"},
    ]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_systems("mock_token")

    assert len(result) == 2
    assert result[0]['system_name'] == "system1.example.com"
    assert result[0]['system_id'] == "1001"
    assert route.called

@pytest.mark.asyncio
async def test_get_system_details(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_details = {
        "id": 1001,
        "profile_name": "system1.example.com",
        "last_boot": "2023-10-27 10:00:00",
    }
    mock_uuid = "550e8400-e29b-41d4-a716-446655440000"
    mock_cpu = {
        "id": 1001,
        "family": "6",
        "model": "Intel Xeon",
        "vendor": "GenuineIntel",
        "mhz": "2500.000",
        "arch": "x86_64"
    }
    mock_network = {
        "id": 1001,
        "hostname": "system1.example.com",
        "ip": "192.168.1.10",
        "ip6": "fe80::1"
    }
    mock_products = [
        {"friendlyName": "SLES 15 SP4", "isBaseProduct": True}
    ]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getDetails").mock(return_value=Response(200, json={"success": True, "result": mock_details}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUuid").mock(return_value=Response(200, json={"success": True, "result": mock_uuid}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getCpu").mock(return_value=Response(200, json={"success": True, "result": mock_cpu}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getNetwork").mock(return_value=Response(200, json={"success": True, "result": mock_network}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getInstalledProducts").mock(return_value=Response(200, json={"success": True, "result": mock_products}))

    result = await server._get_system_details(system_id, mock_ctx, "mock_token")

    assert result['system_name'] == "system1.example.com"
    assert result['cpu']['model'] == "Intel Xeon"
    assert result['network']['ip'] == "192.168.1.10"
    assert result['installed_products'] == ["SLES 15 SP4"]

@pytest.mark.asyncio
async def test_add_system(mock_uyuni, mock_ctx, monkeypatch):
    base_url = server.CONFIG["UYUNI_SERVER"]
    monkeypatch.setenv("UYUNI_SSH_PRIV_KEY", "secret_key")
    monkeypatch.setenv("UYUNI_SSH_PRIV_KEY_PASS", "passphrase")

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    route_bootstrap = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/bootstrapWithPrivateSshKey").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._add_system(
        host="new-system",
        token="mock_token",
        activation_key="1-KEY",
        ctx=mock_ctx,
    )
    assert "successfully scheduled" in result
    assert route_bootstrap.called

    payload = json.loads(route_bootstrap.calls.last.request.content)
    assert payload['host'] == "new-system"
    assert payload['activationKey'] == "1-KEY"
    assert payload['sshPrivKey'] == "secret_key"
    assert payload['sshPrivKeyPass'] == "passphrase"

@pytest.mark.asyncio
async def test_get_system_updates(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_relevant = [
        {"id": 501, "advisory_name": "SUSE-RU-2023:1234", "advisory_type": "Security Advisory", "advisory_synopsis": "Fixes stuff"}
    ]
    mock_unscheduled = []
    mock_cves = ["CVE-2023-0001"]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(return_value=Response(200, json={"success": True, "result": mock_relevant}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(return_value=Response(200, json={"success": True, "result": mock_unscheduled}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/listCves").mock(return_value=Response(200, json={"success": True, "result": mock_cves}))

    result = await server._get_system_updates(system_id, "mock_token", mock_ctx)

    assert result['has_pending_updates'] is True
    assert result['update_count'] == 1
    assert result['updates'][0]['advisory_name'] == "SUSE-RU-2023:1234"
    assert result['updates'][0]['cves'] == []
    assert result['meta']['include_cves'] is False


@pytest.mark.asyncio
async def test_get_system_updates_with_cves_and_pagination(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_relevant = [
        {"id": 501, "advisory_name": "ADV-1", "advisory_type": "Security", "advisory_synopsis": "Fix 1"},
        {"id": 502, "advisory_name": "ADV-2", "advisory_type": "Bugfix", "advisory_synopsis": "Fix 2"},
    ]
    mock_unscheduled = []
    mock_cves = ["CVE-2023-0001"]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(return_value=Response(200, json={"success": True, "result": mock_relevant}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(return_value=Response(200, json={"success": True, "result": mock_unscheduled}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/listCves").mock(return_value=Response(200, json={"success": True, "result": mock_cves}))

    result = await server._get_system_updates(system_id, "mock_token", mock_ctx, include_cves=True, limit=1, offset=0)

    assert result['meta']['include_cves'] is True
    assert result['meta']['returned_count'] == 1
    assert result['meta']['truncated'] is True
    assert result['updates'][0]['cves'] == ["CVE-2023-0001"]


@pytest.mark.asyncio
async def test_get_system_updates_tool_compact_default(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_relevant = [
        {
            "id": 501,
            "advisory_name": "ADV-1",
            "advisory_type": "Security",
            "advisory_synopsis": "Fix 1",
            "extra_field": "should_not_be_in_compact",
        }
    ]
    mock_unscheduled = []

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(return_value=Response(200, json={"success": True, "result": mock_relevant}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(return_value=Response(200, json={"success": True, "result": mock_unscheduled}))

    result = await server._get_system_updates(
        system_identifier=system_id,
        token="mock_token",
        ctx=mock_ctx,
        include_cves=False,
        limit=None,
        offset=0,
        compact_updates=True,
    )

    assert result['meta']['include_cves'] is False
    assert result['update_count'] == 1
    assert 'cves' not in result['updates'][0]
    assert 'extra_field' not in result['updates'][0]
    assert result['updates'][0]['update_id'] == 501


@pytest.mark.parametrize(
    "limit,offset,expected_limit,expected_offset",
    [
        (None, -5, None, 0),
        (0, -1, 0, 0),
        (-3, 2, 0, 2),
        (999, 0, 200, 0),
    ],
)
def test_normalize_pagination_edge_cases(limit, offset, expected_limit, expected_offset):
    normalized_limit, normalized_offset = server.normalize_pagination(limit=limit, offset=offset)
    assert normalized_limit == expected_limit
    assert normalized_offset == expected_offset


def test_client_supports_elicitation(mock_ctx):
    mock_ctx.session.check_client_capability.return_value = True
    assert server.client_supports_elicitation(mock_ctx) is True


@pytest.mark.asyncio
async def test_elicit_approval_skips_when_capability_missing(mock_ctx):
    mock_ctx.session.check_client_capability.return_value = False
    mock_ctx.elicit = AsyncMock()

    result = await server.elicit_approval(mock_ctx, "prompt")

    assert result is True
    mock_ctx.elicit.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("approve_value,expected", [(True, True), (False, False)])
async def test_elicit_approval_accept_result(mock_ctx, approve_value, expected):
    mock_ctx.session.check_client_capability.return_value = True
    mock_ctx.elicit = AsyncMock(
        return_value=MagicMock(action="accept", data={"approve": approve_value})
    )

    result = await server.elicit_approval(mock_ctx, "prompt")

    assert result is expected


@pytest.mark.asyncio
async def test_elicit_approval_decline_result(mock_ctx):
    mock_ctx.session.check_client_capability.return_value = True
    mock_ctx.elicit = AsyncMock(return_value=MagicMock(action="decline", data={"approve": True}))

    result = await server.elicit_approval(mock_ctx, "prompt")

    assert result is False


@pytest.mark.asyncio
async def test_get_system_updates_type_filter_and_counts(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_relevant = [
        {
            "id": 501,
            "advisory_name": "ADV-SEC",
            "advisory_type": "Security Advisory",
            "advisory_synopsis": "Security fix",
        },
        {
            "id": 502,
            "advisory_name": "ADV-BUG",
            "advisory_type": "Bug Fix Advisory",
            "advisory_synopsis": "Bug fix",
        },
    ]
    mock_unscheduled = [
        {"advisory_name": "ADV-SEC"}
    ]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_relevant})
    )
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_unscheduled})
    )

    result = await server._get_system_updates(
        system_identifier=system_id,
        token="mock_token",
        ctx=mock_ctx,
        include_cves=False,
        advisory_types=["security advisory"],
    )

    assert result["update_count"] == 1
    assert result["pending_update_count"] == 1
    assert result["queued_update_count"] == 0
    assert result["updates"][0]["advisory_name"] == "ADV-SEC"
    assert result["updates"][0]["application_status"] == "Pending"

@pytest.mark.asyncio
async def test_get_system_event_history(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001
    limit = 10
    offset = 0

    mock_data = [
        {"summary":"Hardware List Refresh scheduled by (system)","details":"","completed":"2026-01-10T04:00:07Z"}
    ]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getEventHistory").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._get_system_event_history(system_id, limit, offset, None, mock_ctx, "mock_token")

    assert isinstance(result, list)
    assert len(result) == 1
    assert result[0]['summary'] == "Hardware List Refresh scheduled by (system)"

    assert route.called
    assert route.calls.last.request.url.params['sid'] == str(system_id)

@pytest.mark.asyncio
async def test_schedule_specific_update(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001
    errata_id = 501

    route = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/scheduleApplyErrata").mock(
        return_value=Response(200, json={"success": True, "result": [12345]})
    )

    result = await server._schedule_specific_update(system_id, errata_id, mock_ctx, "mock_token")
    assert "successfully scheduled" in result
    assert f"{base_url}/rhn/schedule/ActionDetails.do?aid=12345" in result
    assert route.called

    payload = json.loads(route.calls.last.request.content)
    assert payload['sid'] == system_id
    assert payload['errataIds'] == [errata_id]
    assert payload['allowModules'] is True

@pytest.mark.asyncio
async def test_schedule_pending_updates_to_system(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_relevant = [
        {"id": 501, "advisory_name": "SUSE-RU-2023:1234", "advisory_type": "Security Advisory", "advisory_synopsis": "Fixes stuff"}
    ]
    mock_unscheduled = []
    mock_cves = ["CVE-2023-0001"]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(return_value=Response(200, json={"success": True, "result": mock_relevant}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(return_value=Response(200, json={"success": True, "result": mock_unscheduled}))
    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/listCves").mock(return_value=Response(200, json={"success": True, "result": mock_cves}))

    route_schedule = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/scheduleApplyErrata").mock(
        return_value=Response(200, json={"success": True, "result": [12345]})
    )

    result = await server._schedule_pending_updates_to_system(system_id, "mock_token", mock_ctx)
    assert "successfully scheduled" in result
    assert f"{base_url}/rhn/schedule/ActionDetails.do?aid=12345" in result
    assert route_schedule.called

    payload = json.loads(route_schedule.calls.last.request.content)
    assert payload['sid'] == system_id
    assert payload['errataIds'] == [501]
    assert payload['allowModules'] is True

@pytest.mark.asyncio
async def test_remove_system(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": [{"id": 1001, "name": "sys1"}]})
    )

    route_delete = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/deleteSystem").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._remove_system(system_id, mock_ctx, "mock_token")
    assert "successfully removed" in result
    assert route_delete.called

@pytest.mark.asyncio
async def test_schedule_system_reboot(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001

    route_reboot = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/scheduleReboot").mock(
        return_value=Response(200, json={"success": True, "result": 12346})
    )

    result = await server._schedule_system_reboot(system_id, "mock_token", mock_ctx)
    assert "successfully scheduled" in result
    assert f"{base_url}/rhn/schedule/ActionDetails.do?aid=12346" in result
    assert route_reboot.called

@pytest.mark.asyncio
async def test_cancel_action(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    action_id = 12345

    route = mock_uyuni.post(f"{base_url}/rhn/manager/api/schedule/cancelActions").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._cancel_action(action_id, "mock_token", mock_ctx)
    assert "Successfully canceled action" in result
    assert route.called

@pytest.mark.asyncio
async def test_create_system_group(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    group_name = "new-group"
    description = "description"

    route_create = mock_uyuni.post(f"{base_url}/rhn/manager/api/systemgroup/create").mock(
        return_value=Response(200, json={"success": True, "result": {"id": 101, "name": group_name}})
    )

    result = await server._create_system_group(group_name, "mock_token", mock_ctx, description=description)
    assert "Successfully created system group" in result
    assert route_create.called

@pytest.mark.asyncio
async def test_list_group_systems(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    group_name = "my-group"

    mock_data = [
        {"id": 1001, "name": "system1.example.com"},
        {"id": 1002, "name": "system2.example.com"}
    ]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/systemgroup/listSystemsMinimal").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_group_systems(group_name, "mock_token")

    assert len(result) == 2
    assert result[0]['system_name'] == "system1.example.com"
    assert route.called
    assert route.calls.last.request.url.params['systemGroupName'] == group_name

@pytest.mark.asyncio
async def test_add_systems_to_group(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    group_name = "my-group"
    system_ids = [1001, 1002]

    route_add = mock_uyuni.post(f"{base_url}/rhn/manager/api/systemgroup/addOrRemoveSystems").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._manage_group_systems(group_name, system_ids, True, mock_ctx)
    assert "Successfully added" in result
    assert route_add.called

    payload = json.loads(route_add.calls.last.request.content)
    assert payload['add'] is True
    assert payload['serverIds'] == system_ids

@pytest.mark.asyncio
async def test_remove_systems_from_group(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    group_name = "my-group"
    system_ids = [1001]

    route_remove = mock_uyuni.post(f"{base_url}/rhn/manager/api/systemgroup/addOrRemoveSystems").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._manage_group_systems(group_name, system_ids, False, mock_ctx)
    assert "Successfully removed" in result
    assert route_remove.called

    payload = json.loads(route_remove.calls.last.request.content)
    assert payload['add'] is False
    assert payload['serverIds'] == system_ids

@pytest.mark.asyncio
async def test_get_system_event_details(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 1001
    event_id = 123

    mock_details = {
        "id": 123,
        "history_type": "System reboot",
        "status": "Completed",
        "summary": "System reboot scheduled by admin",
        "completed": "2025-11-27T15:37:28Z"
    }

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getEventDetails").mock(
        return_value=Response(200, json={"success": True, "result": mock_details})
    )

    result = await server._get_system_event_details(system_id, event_id, mock_ctx, "mock_token")

    assert result['id'] == 123
    assert result['history_type'] == "System reboot"
    assert route.called
    assert route.calls.last.request.url.params['sid'] == str(system_id)
    assert route.calls.last.request.url.params['eid'] == str(event_id)

@pytest.mark.asyncio
async def test_find_systems_by_name(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    name = "system1"

    mock_data = [
        {"id": 1001, "name": "system1.example.com"},
    ]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/search/hostname").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._find_systems_by_name(name, "mock_token")

    assert len(result) == 1
    assert result[0]['system_name'] == "system1.example.com"
    assert route.called
    assert route.calls.last.request.url.params['searchTerm'] == name

@pytest.mark.asyncio
async def test_find_systems_by_ip(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    ip = "192.168.1.10"

    mock_data = [
        {"id": 1001, "name": "system1.example.com", "ip": "192.168.1.10"},
    ]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/search/ip").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._find_systems_by_ip(ip, "mock_token")

    assert len(result) == 1
    assert result[0]['system_name'] == "system1.example.com"
    assert result[0]['ip'] == "192.168.1.10"
    assert route.called
    assert route.calls.last.request.url.params['searchTerm'] == ip

@pytest.mark.asyncio
async def test_check_all_systems_for_updates(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    # Mock list systems
    mock_systems = [{"id": 1001, "name": "system1"}]
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": mock_systems})
    )

    # Mock updates for system 1001
    mock_relevant = [{"id": 501, "advisory_name": "ADV-1"}]
    mock_unscheduled = []
    mock_cves = ["CVE-1"]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_relevant})
    )
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_unscheduled})
    )
    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/listCves").mock(
        return_value=Response(200, json={"success": True, "result": mock_cves})
    )

    result = await server._check_all_systems_for_updates("mock_token", mock_ctx)

    assert 'items' in result
    assert 'meta' in result
    assert len(result['items']) == 1
    assert result['items'][0]['system_id'] == "1001"
    assert result['items'][0]['update_count'] == 1
    assert result['meta']['include_updates'] is False
    assert result['meta']['include_cves'] is False


@pytest.mark.asyncio
async def test_check_all_systems_for_updates_expanded(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_systems = [{"id": 1001, "name": "system1"}]
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": mock_systems})
    )

    mock_relevant = [{"id": 501, "advisory_name": "ADV-1"}]
    mock_unscheduled = []

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_relevant})
    )
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_unscheduled})
    )

    result = await server._check_all_systems_for_updates(
        "mock_token",
        mock_ctx,
        include_updates=True,
        include_cves=False,
        updates_per_system=10,
    )

    assert len(result['items']) == 1
    assert 'updates' in result['items'][0]
    assert result['items'][0]['updates_truncated'] is False
    assert result['meta']['include_updates'] is True
    assert result['meta']['updates_per_system'] == 10


@pytest.mark.asyncio
async def test_check_all_systems_for_updates_pagination(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_systems = [
        {"id": 1001, "name": "system1"},
        {"id": 1002, "name": "system2"},
        {"id": 1003, "name": "system3"},
    ]
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": mock_systems})
    )

    mock_relevant = [{"id": 501, "advisory_name": "ADV-1"}]
    mock_unscheduled = []

    relevant_route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getRelevantErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_relevant})
    )
    unscheduled_route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_unscheduled})
    )

    result = await server._check_all_systems_for_updates(
        "mock_token",
        mock_ctx,
        include_updates=False,
        include_cves=False,
        system_limit=1,
        system_offset=1,
        updates_per_system=10,
    )

    assert len(relevant_route.calls) == 1
    assert len(unscheduled_route.calls) == 1
    assert relevant_route.calls.last.request.url.params['sid'] == "1002"
    assert unscheduled_route.calls.last.request.url.params['sid'] == "1002"

    assert len(result['items']) == 1
    assert result['items'][0]['system_id'] == "1002"
    assert result['meta']['total_count'] == 3
    assert result['meta']['limit'] == 1
    assert result['meta']['offset'] == 1
    assert result['meta']['next_offset'] == 2


@pytest.mark.asyncio
async def test_check_all_systems_for_updates_no_active_systems(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    result = await server._check_all_systems_for_updates("mock_token", mock_ctx)

    assert result["items"] == []
    assert result["meta"]["total_count"] == 0
    assert result["meta"]["returned_count"] == 0
    assert result["meta"]["limit"] == 25
    assert result["meta"]["offset"] == 0

@pytest.mark.asyncio
async def test_list_systems_needing_update_for_cve(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    cve = "CVE-2023-1234"

    mock_errata = [{"advisory_name": "ADV-1"}]
    mock_affected = [{"id": 1001, "name": "system1"}]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/findByCve").mock(
        return_value=Response(200, json={"success": True, "result": mock_errata})
    )
    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/listAffectedSystems").mock(
        return_value=Response(200, json={"success": True, "result": mock_affected})
    )

    result = await server._list_systems_needing_update_for_cve(cve, "mock_token", mock_ctx)

    assert 'items' in result
    assert 'meta' in result
    assert len(result['items']) == 1
    assert result['items'][0]['system_id'] == "1001"
    assert result['items'][0]['cve_identifier'] == cve
    assert result['meta']['returned_count'] == 1
    assert result['meta']['filters']['cve_identifier'] == cve

@pytest.mark.asyncio
async def test_list_systems_needing_update_for_cve_invalid_format(mock_ctx):
    with pytest.raises(ValueError, match="Invalid CVE identifier"):
        await server._list_systems_needing_update_for_cve("CVE-000-0000", "mock_token", mock_ctx)

@pytest.mark.asyncio
async def test_list_systems_needing_update_for_cve_no_errata(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    cve = "CVE-0000-0000"

    mock_uyuni.get(f"{base_url}/rhn/manager/api/errata/findByCve").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    result = await server._list_systems_needing_update_for_cve(cve, "mock_token", mock_ctx)

    assert result["items"] == []
    assert result["meta"]["status"] == "no_errata_found"
    assert result["meta"]["filters"]["cve_identifier"] == cve

@pytest.mark.asyncio
async def test_list_systems_needing_reboot(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_data = [{"id": 1001, "name": "system1"}]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSuggestedReboot").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_systems_needing_reboot("mock_token")

    assert 'items' in result
    assert 'meta' in result
    assert len(result['items']) == 1
    assert result['items'][0]['system_id'] == "1001"
    assert result['items'][0]['reboot_status'] == 'reboot_required'
    assert result['meta']['returned_count'] == 1
    assert route.called

@pytest.mark.asyncio
async def test_list_all_scheduled_actions(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_data = [{"id": 123, "name": "Reboot"}]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/schedule/listAllActions").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_all_scheduled_actions("mock_token")

    assert 'items' in result
    assert 'meta' in result
    assert len(result['items']) == 1
    assert result['items'][0]['action_id'] == 123
    assert result['meta']['returned_count'] == 1
    assert route.called


@pytest.mark.asyncio
async def test_list_all_scheduled_actions_filters_and_pagination(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_data = [
        {"id": 1, "name": "A", "type": "Apply states", "scheduler": "admin"},
        {"id": 2, "name": "B", "type": "Build an Image Profile", "scheduler": "admin"},
        {"id": 3, "name": "C", "type": "Apply states", "scheduler": "system"},
    ]

    mock_uyuni.get(f"{base_url}/rhn/manager/api/schedule/listAllActions").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_all_scheduled_actions(
        "mock_token",
        limit=1,
        offset=0,
        action_types=["Apply states"],
        scheduler="admin",
    )

    assert len(result['items']) == 1
    assert result['items'][0]['type'] == "Apply states"
    assert result['items'][0]['scheduler'] == "admin"
    assert result['meta']['truncated'] is False
    assert result['meta']['filters']['action_types'] == ["Apply states"]
    assert 'statuses' not in result['meta']['filters']
    assert "Apply states" in result['meta']['observed_action_types']
    assert "admin" in result['meta']['observed_schedulers']

@pytest.mark.asyncio
async def test_list_activation_keys(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_data = [{"key": "1-KEY", "description": "My Key"}]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/activationkey/listActivationKeys").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_activation_keys("mock_token", mock_ctx)

    assert len(result) == 1
    assert result[0]['key'] == "1-KEY"
    assert route.called

@pytest.mark.asyncio
async def test_get_unscheduled_errata(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = "1001"

    mock_data = [{"advisory_name": "ADV-1"}]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getUnscheduledErrata").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._get_unscheduled_errata(system_id, "mock_token")

    assert len(result) == 1
    assert result[0]['advisory_name'] == "ADV-1"
    assert result[0]['system_id'] == system_id
    assert route.called
    assert route.calls.last.request.url.params['sid'] == system_id

@pytest.mark.asyncio
async def test_list_system_groups(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]

    mock_data = [{"id": 10, "name": "group1", "description": "desc", "system_count": 5}]

    route = mock_uyuni.get(f"{base_url}/rhn/manager/api/systemgroup/listAllGroups").mock(
        return_value=Response(200, json={"success": True, "result": mock_data})
    )

    result = await server._list_system_groups("mock_token", mock_ctx)

    assert len(result) == 1
    assert result[0]['id'] == "10"
    assert result[0]['name'] == "group1"
    assert route.called

@pytest.mark.asyncio
async def test_api_error_500(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(500, text="Internal Server Error")
    )
    with pytest.raises(HTTPError) as excinfo:
        await server._list_systems("mock_token")
    assert excinfo.value.status_code == 500
    assert f"{base_url}/rhn/manager/api/system/listSystems" in str(excinfo.value)

@pytest.mark.asyncio
async def test_auth_failure_401(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]
    # Override the default login mock
    mock_uyuni.post(f"{base_url}/rhn/manager/api/oidcLogin").mock(
        return_value=Response(401, text="Unauthorized")
    )
    with pytest.raises(AuthError) as excinfo:
        await server._list_systems("mock_token")
    assert excinfo.value.status_code == 401
    assert f"{base_url}/rhn/manager/api/oidcLogin" in str(excinfo.value)

@pytest.mark.asyncio
async def test_add_system_already_exists(mock_uyuni, mock_ctx, monkeypatch):
    base_url = server.CONFIG["UYUNI_SERVER"]
    monkeypatch.setenv("UYUNI_SSH_PRIV_KEY", "secret")

    # Mock listSystems to return existing system
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": [{"id": 1001, "name": "existing-system"}]})
    )

    result = await server._add_system("existing-system", "mock_token", mock_ctx, activation_key="key")
    assert "already exists" in result

@pytest.mark.asyncio
async def test_add_system_missing_ssh_key(mock_uyuni, mock_ctx, monkeypatch):
    base_url = server.CONFIG["UYUNI_SERVER"]
    monkeypatch.delenv("UYUNI_SSH_PRIV_KEY", raising=False)

    # Mock listSystems (empty)
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="key")
    assert "UYUNI_SSH_PRIV_KEY environment variable is not set" in result

@pytest.mark.asyncio
async def test_add_system_timeout(mock_uyuni, mock_ctx, monkeypatch):
    base_url = server.CONFIG["UYUNI_SERVER"]
    monkeypatch.setenv("UYUNI_SSH_PRIV_KEY", "secret")

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    # Mock bootstrap to raise TimeoutException
    mock_uyuni.post(f"{base_url}/rhn/manager/api/system/bootstrapWithPrivateSshKey").mock(
        side_effect=httpx.TimeoutException("Timeout")
    )

    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="key")
    assert "process started" in result
    assert "may take some time" in result

@pytest.mark.asyncio
async def test_remove_system_not_found(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    system_id = 9999

    # Mock listSystems (does not contain 9999)
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": [{"id": 1001, "name": "sys1"}]})
    )

    result = await server._remove_system(system_id, mock_ctx, "mock_token")
    assert f"System with ID {system_id} not found" in result

@pytest.mark.asyncio
async def test_resolve_system_id_by_name_not_found(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    name = "non-existent"

    # Mock getId returning empty list
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getId").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    with pytest.raises(NotFoundError):
        await server._get_system_details(name, mock_ctx, "mock_token")

@pytest.mark.asyncio
async def test_resolve_system_id_by_name_multiple_found(mock_uyuni, mock_ctx):
    base_url = server.CONFIG["UYUNI_SERVER"]
    name = "ambiguous"

    # Mock getId returning multiple
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/getId").mock(
        return_value=Response(200, json={"success": True, "result": [{"id": 1}, {"id": 2}]})
    )

    with pytest.raises(UnexpectedResponse) as excinfo:
        await server._get_system_details(name, mock_ctx, "mock_token")
    assert "Multiple systems found" in str(excinfo.value)
    assert f"{base_url}/rhn/manager/api/system/getId" in str(excinfo.value)

@pytest.mark.asyncio
async def test_malformed_api_response(mock_uyuni):
    base_url = server.CONFIG["UYUNI_SERVER"]

    # Mock listSystems returning something that is not a list
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": "not-a-list"})
    )

    result = await server._list_systems("mock_token")
    assert result == []

def test_write_tool_disabled(monkeypatch):
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_WRITE_TOOLS_ENABLED", False)

    def dummy_func():
        pass

    # When disabled, decorator returns original function
    decorated = server.write_tool()(dummy_func)
    assert decorated is dummy_func

def test_write_tool_enabled(monkeypatch):
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_WRITE_TOOLS_ENABLED", True)

    # Mock mcp.tool to verify it wraps the function
    mock_tool_decorator = MagicMock(side_effect=lambda f: f)
    mock_tool_factory = MagicMock(return_value=mock_tool_decorator)

    with patch.object(server.mcp, 'tool', mock_tool_factory):
        def dummy_func():
            pass

        server.write_tool()(dummy_func)
        assert mock_tool_factory.called

@pytest.mark.asyncio
async def test_auth_middleware_extracts_token():
    middleware = server.AuthTokenMiddleware()

    mock_ctx = MagicMock()
    # Mock the nested structure: ctx.fastmcp_context.request_context.request.headers
    mock_ctx.fastmcp_context.request_context.request.headers = {'authorization': 'Bearer my-token'}
    mock_ctx.fastmcp_context.set_state = AsyncMock()

    async def call_next(ctx):
        return "ok"

    await middleware.on_call_tool(mock_ctx, call_next)

    mock_ctx.fastmcp_context.set_state.assert_awaited_once_with('token', 'my-token')

@pytest.mark.asyncio
async def test_auth_middleware_missing_header():
    middleware = server.AuthTokenMiddleware()

    mock_ctx = MagicMock()
    mock_ctx.fastmcp_context.request_context.request.headers = {}
    mock_ctx.fastmcp_context.set_state = AsyncMock()

    async def call_next(ctx):
        return "ok"

    await middleware.on_call_tool(mock_ctx, call_next)

    mock_ctx.fastmcp_context.set_state.assert_awaited_once_with('token', None)

@pytest.mark.asyncio
async def test_auth_middleware_malformed_header():
    middleware = server.AuthTokenMiddleware()

    mock_ctx = MagicMock()
    mock_ctx.fastmcp_context.request_context.request.headers = {'authorization': 'Basic user:pass'}
    mock_ctx.fastmcp_context.set_state = AsyncMock()

    async def call_next(ctx):
        return "ok"

    await middleware.on_call_tool(mock_ctx, call_next)

    mock_ctx.fastmcp_context.set_state.assert_awaited_once_with('token', None)

def test_main_cli_stdio(monkeypatch):
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_TRANSPORT", "stdio")

    with patch.object(server.mcp, 'run') as mock_run:
        server.main_cli()
        mock_run.assert_called_with(transport="stdio")

def test_main_cli_http(monkeypatch):
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_TRANSPORT", "http")
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_HOST", "localhost")
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_PORT", 8000)
    monkeypatch.setitem(server.CONFIG, "AUTH_SERVER", None)

    with patch.object(server.mcp, 'run') as mock_run:
        server.main_cli()
        mock_run.assert_called_with(transport="streamable-http", host="localhost", port=8000)

def test_get_public_base_url_prefers_explicit_public_url():
    config = {
        "UYUNI_MCP_HOST": "0.0.0.0",
        "UYUNI_MCP_PORT": 8000,
        "UYUNI_MCP_PUBLIC_URL": "https://mcp.example.com/",
    }

    assert server._get_public_base_url(config) == "https://mcp.example.com"

def test_get_public_base_url_rewrites_wildcard_bind_host():
    config = {
        "UYUNI_MCP_HOST": "0.0.0.0",
        "UYUNI_MCP_PORT": 8000,
        "UYUNI_MCP_PUBLIC_URL": None,
    }

    assert server._get_public_base_url(config) == "http://127.0.0.1:8000"


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["decline", "cancel"])
@pytest.mark.parametrize(
    "tool_func,args,kwargs",
    [
        (server._schedule_system_reboot, ("1001", "mock_token"), {}),
        (server._remove_system, ("1001",), {"token": "mock_token"}),
        (server._schedule_pending_updates_to_system, ("1001", "mock_token"), {}),
        (server._schedule_specific_update, ("1001", 501), {"token": "mock_token"}),
        (server._cancel_action, (12345, "mock_token"), {}),
        (server._create_system_group, ("new-group", "mock_token"), {}),
        (server._manage_group_systems, ("my-group", ["1001"], True), {}),
        (server._manage_group_systems, ("my-group", ["1001"], False), {}),
    ],
)
async def test_mutating_tools_abort_when_approval_not_accepted(mock_uyuni, mock_ctx, action, tool_func, args, kwargs):
    mock_ctx.session.check_client_capability.return_value = True
    mock_ctx.elicit = AsyncMock(return_value=MagicMock(action=action, data={"approve": False}))

    result = await tool_func(*args, ctx=mock_ctx, **kwargs)

    assert result == "Operation cancelled."
    assert len(mock_uyuni.calls) == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["decline", "cancel"])
async def test_add_system_approval_declined(mock_uyuni, mock_ctx, action):
    base_url = server.CONFIG["UYUNI_SERVER"]
    mock_ctx.session.check_client_capability.return_value = True
    mock_ctx.elicit = AsyncMock(return_value=MagicMock(action=action, data={"approve": False}))

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )
    bootstrap_route = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/bootstrapWithPrivateSshKey").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="1-KEY")
    assert result == "Operation cancelled."
    assert not bootstrap_route.called


@pytest.mark.asyncio
async def test_add_system_activation_key_elicitation_accept(mock_uyuni, mock_ctx, monkeypatch):
    base_url = server.CONFIG["UYUNI_SERVER"]
    monkeypatch.setenv("UYUNI_SSH_PRIV_KEY", "secret_key")
    mock_ctx.session.check_client_capability.return_value = True

    mock_ctx.elicit = AsyncMock(
        side_effect=[
            MagicMock(action="accept", data=MagicMock(activation_key="1-ELICITED-KEY")),
            MagicMock(action="accept", data={"approve": True}),
        ]
    )
    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )
    route_bootstrap = mock_uyuni.post(f"{base_url}/rhn/manager/api/system/bootstrapWithPrivateSshKey").mock(
        return_value=Response(200, json={"success": True, "result": 1})
    )

    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="")
    assert "successfully scheduled" in result
    assert route_bootstrap.called
    payload = json.loads(route_bootstrap.calls.last.request.content)
    assert payload["activationKey"] == "1-ELICITED-KEY"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "action,expected_msg",
    [
        ("decline", "System addition declined because no activation key was provided."),
        ("cancel", "System addition cancelled."),
    ],
)
async def test_add_system_activation_key_elicitation_abort(mock_ctx, action, expected_msg):
    mock_ctx.session.check_client_capability.return_value = True
    mock_ctx.elicit = AsyncMock(return_value=MagicMock(action=action, data=None))

    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="")
    assert result == expected_msg


@pytest.mark.asyncio
async def test_add_system_activation_key_fallback_when_elicitation_unsupported(mock_ctx):
    mock_ctx.session.check_client_capability.return_value = False
    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="")
    assert result == "You need to provide an activation key."


@pytest.mark.asyncio
async def test_add_system_empty_ssh_key(mock_uyuni, mock_ctx, monkeypatch):
    base_url = server.CONFIG["UYUNI_SERVER"]
    monkeypatch.setenv("UYUNI_SSH_PRIV_KEY", "")

    mock_uyuni.get(f"{base_url}/rhn/manager/api/system/listSystems").mock(
        return_value=Response(200, json={"success": True, "result": []})
    )

    result = await server._add_system("new-system", "mock_token", mock_ctx, activation_key="key")
    assert "UYUNI_SSH_PRIV_KEY environment variable is not set" in result


def test_write_tool_disabled_does_not_call_mcp_tool(monkeypatch):
    monkeypatch.setitem(server.CONFIG, "UYUNI_MCP_WRITE_TOOLS_ENABLED", False)

    mock_tool_factory = MagicMock()
    with patch.object(server.mcp, "tool", mock_tool_factory):
        def dummy_write_func():
            pass

        decorated = server.write_tool(description="Test tool")(dummy_write_func)
        assert decorated is dummy_write_func
        mock_tool_factory.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "auth_header,expected_token",
    [
        ("Bearer my-valid-token", "my-valid-token"),
        ("Bearer   token-with-extra-spaces", "token-with-extra-spaces"),
        ("bearer lowercase-scheme", None),
        ("Bearer", None),
        ("Bearer token extra-part", None),
        ("Basic dXNlcjpwYXNz", None),
        ("", None),
    ],
)
async def test_auth_middleware_header_parsing(auth_header, expected_token):
    middleware = server.AuthTokenMiddleware()

    mock_fastmcp_ctx = MagicMock()
    mock_fastmcp_ctx.request_context.request.headers = (
        {"authorization": auth_header} if auth_header is not None else {}
    )
    mock_fastmcp_ctx.set_state = AsyncMock()

    mock_ctx = MagicMock(fastmcp_context=mock_fastmcp_ctx)

    async def call_next(ctx):
        return "call_next_result"

    res = await middleware.on_call_tool(mock_ctx, call_next)

    mock_fastmcp_ctx.set_state.assert_awaited_once_with("token", expected_token)
    assert res == "call_next_result"


@pytest.mark.asyncio
async def test_extract_token_variations(mock_ctx):
    mock_ctx.get_state.return_value = "token-from-state"
    assert await server.extract_token(mock_ctx) == "token-from-state"

    assert await server.extract_token(mock_ctx, token="explicit-token") == "explicit-token"

    async def async_token():
        return "async-resolved-token"

    assert await server.extract_token(mock_ctx, token=async_token()) == "async-resolved-token"
