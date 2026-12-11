import pytest

from remote_mcp_commander.agent.capabilities import native_file_request_allowed


@pytest.mark.parametrize("message_type", [
    "file_write_request", "binary_write_request",
    "upload_start_request",
    "document_preview_request",
    "docx_text_replace_request", "xlsx_range_edit_request", "pdf_render_request",
    "image_preview_request", "path_mutation_request", "archive_extract_request",
    "tree_mutation_request", "git_status_request",
])
def test_unverified_windows_filesystem_dispatch_is_denied(message_type: str) -> None:
    assert not native_file_request_allowed(
        message_type, family="windows", verified_read_enabled=True,
    )
    assert native_file_request_allowed(
        message_type, family="linux", verified_read_enabled=False,
    )
    assert native_file_request_allowed(
        message_type, family="darwin", verified_read_enabled=False,
    )


@pytest.mark.parametrize("message_type", [
    "file_read_request", "file_line_read_request", "file_tail_request",
    "file_read_many_request", "file_root_list_request",
    "directory_list_request", "file_info_request", "directory_tree_request",
    "file_search_request", "file_search_session_start_request",
    "file_search_session_more_request", "file_search_session_list_request",
    "file_search_session_stop_request", "binary_read_request", "download_start_request",
    "download_chunk_request", "transfer_status_request", "transfer_close_request",
])
def test_verified_read_requires_opt_in(message_type: str) -> None:
    assert native_file_request_allowed(
        message_type, family="windows", verified_read_enabled=True,
    )
    assert not native_file_request_allowed(
        message_type, family="windows", verified_read_enabled=False,
    )


def test_nonfilesystem_requests_are_unaffected() -> None:
    assert native_file_request_allowed(
        "command_request", family="windows", verified_read_enabled=False,
    )


def test_windows_upload_requires_separate_opt_in() -> None:
    for message in ("upload_start_request", "upload_chunk_request", "upload_finish_request"):
        assert not native_file_request_allowed(
            message, family="windows", verified_read_enabled=True,
        )
        assert native_file_request_allowed(
            message, family="windows", verified_read_enabled=True, approved_upload_enabled=True,
        )
    assert not native_file_request_allowed(
        "binary_write_request", family="windows", verified_read_enabled=True,
        approved_upload_enabled=True,
    )
