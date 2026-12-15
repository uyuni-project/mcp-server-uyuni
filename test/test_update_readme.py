import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from release.update_readme import (
    format_description,
    generate_tool_list_markdown,
    update_readme_content,
    fetch_tools_via_mcp,
)


def test_format_description_cleaning():
    assert format_description(None) == ""
    assert format_description("") == ""

    # Single-line sentence without period
    assert format_description("Fetches a list of active systems") == "Fetches a list of active systems."

    # Single-line sentence with period
    assert format_description("Fetches a list of active systems.") == "Fetches a list of active systems."

    # Multiline with docstring arguments and returns
    raw_doc = """Fetches details of the specified system.

    Args:
        system_identifier: The system ID or hostname.

    Returns:
        A dictionary containing system details.
    """
    assert format_description(raw_doc) == "Fetches details of the specified system."

    # Multiline first paragraph with wrapped lines
    raw_wrapped = "Checks if a specific system\nhas pending updates\n(relevant errata)."
    assert format_description(raw_wrapped) == "Checks if a specific system has pending updates (relevant errata)."

    # Multiline description with indented Inputs: without empty line
    raw_indented = (
        "List active systems in Uyuni.\n"
        "    Inputs: optional `limit`, `offset`.\n"
        "    Returns: `items`."
    )
    assert format_description(raw_indented) == "List active systems in Uyuni."


def test_update_readme_content_replacement_and_idempotency():
    sample_readme = (
        "# Title\n\n"
        "## Tool List\n\n"
        "* `old_tool`: Old description.\n\n"
        "## Getting Started\n\n"
        "Content here.\n"
    )

    tools = [
        ("list_systems", "Fetches active systems."),
        ("remove_system", "Decommissions a system."),
    ]

    updated = update_readme_content(sample_readme, tools)

    expected = (
        "# Title\n\n"
        "## Tool List\n\n"
        "* `list_systems`: Fetches active systems.\n"
        "* `remove_system`: Decommissions a system.\n\n"
        "## Getting Started\n\n"
        "Content here.\n"
    )
    assert updated == expected

    # Idempotency check: running on already updated content yields identical output
    second_pass = update_readme_content(updated, tools)
    assert second_pass == updated


def test_update_readme_missing_section():
    sample_readme = "# Title\n\nNo tool list section here.\n"
    with pytest.raises(ValueError, match="Could not find '## Tool List' section"):
        update_readme_content(sample_readme, [("tool", "desc")])


@pytest.mark.asyncio
async def test_fetch_tools_via_mcp_pagination(tmp_path):
    mock_tool1 = MagicMock(name="tool1")
    mock_tool1.name = "list_systems"
    mock_tool1.description = "Lists all systems."

    mock_response = MagicMock()
    mock_response.tools = [mock_tool1]
    mock_response.nextCursor = None

    mock_session = AsyncMock()
    mock_session.list_tools.return_value = mock_response

    with patch("release.update_readme.stdio_client") as mock_stdio:
        mock_stdio.return_value.__aenter__.return_value = (MagicMock(), MagicMock())
        with patch("release.update_readme.ClientSession", return_value=mock_session):
            tools = await fetch_tools_via_mcp(tmp_path)
            assert tools == [("list_systems", "Lists all systems.")]