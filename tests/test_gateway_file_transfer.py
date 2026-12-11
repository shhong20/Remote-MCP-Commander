import json

import pytest
from fastapi import HTTPException

from remote_mcp_commander.config import Settings
from remote_mcp_commander.gateway import app as gateway
from remote_mcp_commander.protocol import (
    DownloadChunkBody,
    DownloadChunkResult,
    DownloadStartBody,
    DownloadStartResult,
    TransferCloseResult,
    TransferStatusResult,
    UploadChunkBody,
    UploadChunkResult,
    UploadFinishResult,
    UploadStartBody,
    UploadStartResult,
)


class FakeTransferWebSocket:
    def __init__(self) -> None:
        self.payloads: list[dict[str, object]] = []

    async def send_text(self, raw: str) -> None:
        payload = json.loads(raw)
        self.payloads.append(payload)
        request_id = str(payload["request_id"])
        session_id = str(payload.get("session_id", "f" * 32))
        message_type = payload["type"]
        if message_type == "upload_start_request":
            result = UploadStartResult(
                request_id=request_id,
                session_id=session_id,
                path=str(payload["path"]),
                size=int(payload["size"]),
                sha256=str(payload["sha256"]),
            )
        elif message_type == "upload_chunk_request":
            result = UploadChunkResult(
                request_id=request_id,
                session_id=session_id,
                offset=int(payload["offset"]),
                bytes_accepted=3,
                received=int(payload["offset"]) + 3,
            )
        elif message_type == "upload_finish_request":
            result = UploadFinishResult(
                request_id=request_id,
                session_id=session_id,
                path="/home/ubuntu/large.bin",
                size=3,
                sha256="a" * 64,
                committed=True,
            )
        elif message_type == "download_start_request":
            result = DownloadStartResult(
                request_id=request_id,
                session_id=session_id,
                path=str(payload["path"]),
                size=3,
                sha256="b" * 64,
            )
        elif message_type == "download_chunk_request":
            result = DownloadChunkResult(
                request_id=request_id,
                session_id=session_id,
                data_base64="AQID",
                size=3,
                offset=int(payload["offset"]),
                next_offset=3,
                eof=True,
                sha256="b" * 64,
            )
        elif message_type == "transfer_status_request":
            result = TransferStatusResult(
                request_id=request_id,
                session_id=session_id,
                kind="download",
                path="/home/ubuntu/large.bin",
                size=3,
                transferred=3,
                sha256="b" * 64,
            )
        elif message_type == "transfer_close_request":
            result = TransferCloseResult(
                request_id=request_id,
                session_id=session_id,
                kind="download",
                closed=True,
            )
        else:
            raise AssertionError(f"unexpected message type: {message_type}")
        connection = gateway.connections["server-01"]
        connection.pending[request_id].set_result(result)


def make_settings() -> Settings:
    return Settings(
        agent_token="agent-placeholder-value",
        control_token="control-placeholder-value",
    )


def install_connection(websocket: FakeTransferWebSocket) -> None:
    connection = gateway.AgentConnection(websocket=websocket)  # type: ignore[arg-type]
    connection.capabilities = ["file.transfer_upload", "file.transfer_download"]
    gateway.connections["server-01"] = connection


@pytest.mark.asyncio
async def test_gateway_upload_never_audits_base64_payload(monkeypatch) -> None:
    websocket = FakeTransferWebSocket()
    install_connection(websocket)
    audits: list[tuple[str, dict[str, object]]] = []
    required: list[tuple[str, dict[str, object]]] = []
    monkeypatch.setattr(
        gateway, "audit", lambda event, **fields: audits.append((event, fields))
    )
    monkeypatch.setattr(
        gateway,
        "audit_required",
        lambda event, **fields: required.append((event, fields)),
    )
    try:
        started = await gateway.start_upload_transfer(
            "server-01",
            UploadStartBody(path="/home/ubuntu/large.bin", size=3, sha256="a" * 64),
            make_settings(),
        )
        chunk = await gateway.upload_transfer_chunk(
            "server-01",
            started.session_id,
            UploadChunkBody(offset=0, data_base64="AQID"),
            make_settings(),
        )
        finished = await gateway.finish_upload_transfer(
            "server-01", started.session_id, make_settings()
        )
    finally:
        gateway.connections.pop("server-01", None)

    assert chunk.bytes_accepted == 3
    assert finished.committed is True
    assert required[0][0] == "file_upload_started_requested"
    assert required[-1][0] == "file_upload_finish_requested"
    assert all("data_base64" not in fields for _, fields in audits + required)
    assert audits[1][0] == "file_upload_chunk"
    assert audits[1][1]["bytes_accepted"] == 3


@pytest.mark.asyncio
async def test_gateway_upload_finish_fails_closed_before_agent_on_required_audit_failure(
    monkeypatch,
) -> None:
    websocket = FakeTransferWebSocket()
    install_connection(websocket)

    def fail_audit(*args, **kwargs):
        raise RuntimeError("required audit unavailable")

    monkeypatch.setattr(gateway, "audit_required", fail_audit)
    try:
        with pytest.raises(RuntimeError, match="required audit unavailable"):
            await gateway.finish_upload_transfer(
                "server-01", "a" * 32, make_settings()
            )
    finally:
        gateway.connections.pop("server-01", None)
    assert websocket.payloads == []


@pytest.mark.asyncio
async def test_gateway_download_status_and_close_round_trip(monkeypatch) -> None:
    websocket = FakeTransferWebSocket()
    install_connection(websocket)
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    try:
        started = await gateway.start_download_transfer(
            "server-01",
            DownloadStartBody(path="/home/ubuntu/large.bin"),
            make_settings(),
        )
        chunk = await gateway.download_transfer_chunk(
            "server-01",
            started.session_id,
            DownloadChunkBody(offset=0, max_bytes=262_144),
            make_settings(),
        )
        status = await gateway.transfer_status(
            "server-01", started.session_id, make_settings()
        )
        closed = await gateway.close_transfer(
            "server-01", started.session_id, make_settings()
        )
    finally:
        gateway.connections.pop("server-01", None)

    assert chunk.data_base64 == "AQID"
    assert status.kind == "download"
    assert closed.closed is True
    assert [item["type"] for item in websocket.payloads] == [
        "download_start_request",
        "download_chunk_request",
        "transfer_status_request",
        "transfer_close_request",
    ]


@pytest.mark.asyncio
async def test_gateway_rejects_transfer_without_capability() -> None:
    websocket = FakeTransferWebSocket()
    gateway.connections["server-01"] = gateway.AgentConnection(  # type: ignore[arg-type]
        websocket=websocket
    )
    try:
        with pytest.raises(HTTPException) as exc_info:
            await gateway.start_download_transfer(
                "server-01",
                DownloadStartBody(path="/home/ubuntu/large.bin"),
                make_settings(),
            )
    finally:
        gateway.connections.pop("server-01", None)
    assert exc_info.value.status_code == 409
    assert websocket.payloads == []


@pytest.mark.asyncio
async def test_approved_windows_upload_binds_payload_and_consumes_once(monkeypatch) -> None:
    from remote_mcp_commander.gateway.approvals import ApprovalStore, upload_create_approval_target

    websocket = FakeTransferWebSocket()
    install_connection(websocket)
    gateway.connections["server-01"].capabilities = ["file.transfer_upload_approved_create"]
    store = ApprovalStore()
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    monkeypatch.setattr(gateway, "audit_required", lambda *args, **kwargs: None)
    path = r"C:\Workspace\new.bin"
    digest = "a" * 64
    grant, secret = await store.issue(
        agent_id="server-01", operation="file.upload.create",
        target=upload_create_approval_target(path, 3, digest), ttl_s=60,
    )
    body = UploadStartBody(
        path=path, size=3, sha256=digest, approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        for denied in (
            body.model_copy(update={"approval_secret": None}),
            body.model_copy(update={"path": path + ".other"}),
            body.model_copy(update={"size": 4}),
            body.model_copy(update={"sha256": "b" * 64}),
            body.model_copy(update={"overwrite": True}),
        ):
            with pytest.raises(HTTPException) as exc:
                await gateway.start_upload_transfer("server-01", denied, make_settings())
            assert exc.value.status_code == 403
        assert not websocket.payloads
        started = await gateway.start_upload_transfer("server-01", body, make_settings())
        assert not started.rejected
        assert websocket.payloads[0]["approved_create"] is True
        assert "approval_secret" not in websocket.payloads[0]
        assert "approval_id" not in websocket.payloads[0]
        with pytest.raises(HTTPException) as exc:
            await gateway.start_upload_transfer("server-01", body, make_settings())
        assert exc.value.status_code == 403 and len(websocket.payloads) == 1
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
async def test_gateway_replacement_prepare_checks_approval_before_dispatch(monkeypatch) -> None:
    import base64
    import hashlib

    from remote_mcp_commander.gateway.approvals import (
        ApprovalStore,
        replacement_prepare_approval_target,
    )
    from remote_mcp_commander.protocol import ReplacementPrepareBody, ReplacementPrepareResult

    store = ApprovalStore()
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    monkeypatch.setattr(gateway, "audit_required", lambda *args, **kwargs: None)

    class PrepareSocket(FakeTransferWebSocket):
        async def send_text(self, raw):
            payload = json.loads(raw)
            self.payloads.append(payload)
            connection = gateway.connections["server-01"]
            request_id = str(payload["request_id"])
            connection.pending[request_id].set_result(ReplacementPrepareResult(
                request_id=request_id, transaction_id="f" * 32, state="prepared",
            ))

    websocket = PrepareSocket()
    install_connection(websocket)
    path = r"C:\Workspace\original.txt"
    old = hashlib.sha256(b"original").hexdigest()
    data = b"replacement"
    new = hashlib.sha256(data).hexdigest()
    target = replacement_prepare_approval_target(path, old, new, len(data))
    grant, secret = await store.issue(
        agent_id="server-01", operation="file.replacement.prepare", target=target, ttl_s=60,
    )
    body = ReplacementPrepareBody(
        path=path, expected_sha256=old, sha256=new, size=len(data),
        data_base64=base64.b64encode(data).decode("ascii"),
        approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.prepare_file_replacement("server-01", body, make_settings())
        assert exc.value.status_code == 409
        gateway.connections["server-01"].capabilities = ["file.replacement.prepare"]
        for changed, code in (
            ({"data_base64": "!!!!"}, 422),
            ({"path": path + ".other"}, 403),
            ({"expected_sha256": "0" * 64}, 403),
        ):
            with pytest.raises(HTTPException) as exc:
                await gateway.prepare_file_replacement(
                    "server-01", body.model_copy(update=changed), make_settings(),
                )
            assert exc.value.status_code == code
        assert not websocket.payloads
        reply = await gateway.prepare_file_replacement("server-01", body, make_settings())
        assert reply.state == "prepared"
        assert websocket.payloads[0]["approved_prepare"] is True
        assert "approval_secret" not in websocket.payloads[0]
        with pytest.raises(HTTPException) as exc:
            await gateway.prepare_file_replacement("server-01", body, make_settings())
        assert exc.value.status_code == 403
        assert len(websocket.payloads) == 1
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
async def test_gateway_replacement_status_is_capability_and_transaction_bound(monkeypatch) -> None:
    from remote_mcp_commander.protocol import ReplacementStatusResult

    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)

    class StatusSocket(FakeTransferWebSocket):
        wrong = False

        async def send_text(self, raw):
            payload = json.loads(raw)
            self.payloads.append(payload)
            connection = gateway.connections["server-01"]
            request_id = str(payload["request_id"])
            connection.pending[request_id].set_result(ReplacementStatusResult(
                request_id=request_id,
                transaction_id="b" * 32 if self.wrong else str(payload["transaction_id"]),
                state="prepared",
            ))

    websocket = StatusSocket()
    install_connection(websocket)
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.get_file_replacement_status("server-01", "a" * 32, make_settings())
        assert exc.value.status_code == 409
        gateway.connections["server-01"].capabilities = ["file.replacement.status"]
        status = await gateway.get_file_replacement_status(
            "server-01", "a" * 32, make_settings(),
        )
        assert status.state == "prepared"
        assert websocket.payloads[0]["type"] == "file_replacement_status_request"
        websocket.wrong = True
        with pytest.raises(HTTPException) as exc:
            await gateway.get_file_replacement_status("server-01", "a" * 32, make_settings())
        assert exc.value.status_code == 502
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
async def test_windows_directory_plan_gateway_is_read_only_and_capability_bound(
    monkeypatch,
) -> None:
    from remote_mcp_commander.protocol import WindowsDirectoryPlanBody, WindowsDirectoryPlanResult

    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)

    class PlanSocket(FakeTransferWebSocket):
        wrong = False

        async def send_text(self, raw):
            payload = json.loads(raw)
            self.payloads.append(payload)
            request_id = payload["request_id"]
            gateway.connections["server-01"].pending[request_id].set_result(
                WindowsDirectoryPlanResult(
                    request_id=request_id, operation=payload["operation"],
                    path="C:/other" if self.wrong else payload["path"],
                    destination=payload["destination"], directory_count=2,
                    plan_sha256="a" * 64,
                )
            )

    socket = PlanSocket()
    install_connection(socket)
    body = WindowsDirectoryPlanBody(operation="mkdir", path="C:/workspace/new")
    personal = Settings(
        agent_token="agent-placeholder-value", control_token="control-placeholder-value",
        operation_mode="personal",
    )
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.get_windows_directory_plan("server-01", body, make_settings())
        assert exc.value.status_code == 403 and not socket.payloads
        with pytest.raises(HTTPException) as exc:
            await gateway.get_windows_directory_plan("server-01", body, personal)
        assert exc.value.status_code == 409 and not socket.payloads
        gateway.connections["server-01"].capabilities = ["filesystem.windows_directory_plan"]
        result = await gateway.get_windows_directory_plan("server-01", body, personal)
        assert result.directory_count == 2 and result.plan_sha256 == "a" * 64
        assert socket.payloads[0]["type"] == "directory_windows_plan_request"
        assert "exclusive_maintenance" not in socket.payloads[0]
        assert "approval_secret" not in socket.payloads[0]
        socket.wrong = True
        with pytest.raises(HTTPException) as exc:
            await gateway.get_windows_directory_plan("server-01", body, personal)
        assert exc.value.status_code == 502
        assert not gateway.connections["server-01"].pending
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
async def test_windows_directory_intent_gateway_requires_one_use_approval(monkeypatch) -> None:
    from remote_mcp_commander.gateway.approvals import (
        ApprovalStore,
        directory_intent_approval_target,
    )
    from remote_mcp_commander.protocol import (
        WindowsDirectoryIntentBody,
        WindowsDirectoryIntentResult,
    )

    store = ApprovalStore()
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    monkeypatch.setattr(gateway, "audit_required", lambda *args, **kwargs: None)

    class IntentSocket(FakeTransferWebSocket):
        async def send_text(self, raw):
            payload = json.loads(raw)
            self.payloads.append(payload)
            request_id = payload["request_id"]
            gateway.connections["server-01"].pending[request_id].set_result(
                WindowsDirectoryIntentResult(
                    request_id=request_id, intent_id=request_id,
                    plan_sha256=payload["plan_sha256"], expires_at=1000, recorded=True,
                )
            )

    socket = IntentSocket()
    install_connection(socket)
    settings = Settings(
        agent_token="agent-placeholder-value", control_token="control-placeholder-value",
        operation_mode="personal",
    )
    target = directory_intent_approval_target("a" * 64)
    gateway.validate_approval_target("filesystem.windows_directory.intent", target)
    grant, secret = await store.issue(
        agent_id="server-01", operation="filesystem.windows_directory.intent",
        target=target, ttl_s=60,
    )
    body = WindowsDirectoryIntentBody(
        operation="mkdir", path="C:/workspace/new", plan_sha256="a" * 64,
        approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        with pytest.raises(HTTPException) as exc:
            await gateway.request_windows_directory_intent("server-01", body, settings)
        assert exc.value.status_code == 409
        gateway.connections["server-01"].capabilities = ["filesystem.windows_directory_intent"]
        with pytest.raises(HTTPException) as exc:
            await gateway.request_windows_directory_intent(
                "server-01", body.model_copy(update={"plan_sha256": "b" * 64}), settings,
            )
        assert exc.value.status_code == 403 and not socket.payloads
        reply = await gateway.request_windows_directory_intent("server-01", body, settings)
        assert reply.recorded
        assert socket.payloads[0]["type"] == "directory_windows_intent_request"
        assert socket.payloads[0]["approved_intent"]
        assert "approval_secret" not in socket.payloads[0]
        assert "exclusive_maintenance" not in socket.payloads[0]
        with pytest.raises(HTTPException) as exc:
            await gateway.request_windows_directory_intent("server-01", body, settings)
        assert exc.value.status_code == 403 and len(socket.payloads) == 1
    finally:
        gateway.connections.pop("server-01", None)


class ApprovedTextSocket(FakeTransferWebSocket):
    def __init__(self, *, reject_chunk=False, fail_finish=False):
        super().__init__()
        self.reject_chunk = reject_chunk
        self.fail_finish = fail_finish

    async def send_text(self, raw):
        import base64

        payload = json.loads(raw)
        kind = payload["type"]
        if kind == "upload_start_request":
            return await super().send_text(raw)
        self.payloads.append(payload)
        request_id = payload["request_id"]
        session_id = payload["session_id"]
        start = self.payloads[0]
        if kind == "upload_chunk_request":
            count = len(base64.b64decode(payload["data_base64"]))
            result = UploadChunkResult(
                request_id=request_id, session_id=session_id,
                bytes_accepted=count, received=count, complete=True,
                rejected=self.reject_chunk,
            )
        elif kind == "upload_finish_request":
            if self.fail_finish:
                raise ConnectionError("fixture disconnect")
            result = UploadFinishResult(
                request_id=request_id, session_id=session_id,
                path=start["path"], size=start["size"], sha256=start["sha256"],
                committed=True,
            )
        elif kind == "transfer_close_request":
            result = TransferCloseResult(
                request_id=request_id, session_id=session_id, kind="upload", closed=True,
            )
        else:
            raise AssertionError(kind)
        gateway.connections["server-01"].pending[request_id].set_result(result)


@pytest.mark.asyncio
@pytest.mark.parametrize("content", ["한글\r\n", ""])
async def test_approved_text_create_composes_existing_transfer(monkeypatch, content):
    import hashlib

    from remote_mcp_commander.gateway.approvals import ApprovalStore, upload_create_approval_target
    from remote_mcp_commander.protocol import ApprovedTextCreateBody

    store = ApprovalStore()
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    records = []
    monkeypatch.setattr(gateway, "audit", lambda event, **kw: records.append(kw))
    monkeypatch.setattr(gateway, "audit_required", lambda event, **kw: records.append(kw))
    ws = ApprovedTextSocket()
    install_connection(ws)
    path = r"C:\Workspace\new.txt"
    data = content.encode()
    digest = hashlib.sha256(data).hexdigest()
    grant, secret = await store.issue(
        agent_id="server-01", operation="file.upload.create",
        target=upload_create_approval_target(path, len(data), digest), ttl_s=60,
    )
    body = ApprovedTextCreateBody(
        path=path, content=content, approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        with pytest.raises(HTTPException) as denied:
            await gateway.create_approved_text_file("server-01", body, make_settings())
        assert denied.value.status_code == 409 and not ws.payloads
        gateway.connections["server-01"].capabilities = ["file.transfer_upload_approved_create"]
        for update, code in (({"content": content + "x"}, 403), ({"content": "가" * 90000}, 422)):
            with pytest.raises(HTTPException) as denied:
                await gateway.create_approved_text_file(
                    "server-01", body.model_copy(update=update), make_settings(),
                )
            assert denied.value.status_code == code
        assert not ws.payloads
        result = await gateway.create_approved_text_file("server-01", body, make_settings())
        assert result.committed and result.sha256 == digest and result.size == len(data)
        expected = ["upload_start_request"]
        if data:
            expected.append("upload_chunk_request")
        assert [item["type"] for item in ws.payloads] == expected + ["upload_finish_request"]
        assert ws.payloads[0]["approved_create"] is True
        assert not any("approval_secret" in item for item in ws.payloads + records)
        assert not any("content" in item or "data_base64" in item for item in records)
        with pytest.raises(HTTPException) as replay:
            await gateway.create_approved_text_file("server-01", body, make_settings())
        assert replay.value.status_code == 403
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["chunk", "finish"])
async def test_approved_text_create_never_retries_and_only_abandons_before_finish(
    monkeypatch, stage,
):
    import hashlib

    from remote_mcp_commander.gateway.approvals import ApprovalStore, upload_create_approval_target
    from remote_mcp_commander.protocol import ApprovedTextCreateBody

    store = ApprovalStore()
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    monkeypatch.setattr(gateway, "audit_required", lambda *args, **kwargs: None)
    ws = ApprovedTextSocket(reject_chunk=stage == "chunk", fail_finish=stage == "finish")
    install_connection(ws)
    gateway.connections["server-01"].capabilities = ["file.transfer_upload_approved_create"]
    path = r"C:\Workspace\new.txt"
    grant, secret = await store.issue(
        agent_id="server-01", operation="file.upload.create",
        target=upload_create_approval_target(path, 3, hashlib.sha256(b"abc").hexdigest()),
        ttl_s=60,
    )
    body = ApprovedTextCreateBody(
        path=path, content="abc", approval_id=grant.approval_id, approval_secret=secret,
    )
    try:
        with pytest.raises(HTTPException) as error:
            await gateway.create_approved_text_file("server-01", body, make_settings())
        expected = ["upload_start_request", "upload_chunk_request"]
        if stage == "chunk":
            assert error.value.status_code == 409
            expected.append("transfer_close_request")
        else:
            assert error.value.status_code == 503
            assert "inspect target and session" in error.value.detail
            expected.append("upload_finish_request")
        assert [item["type"] for item in ws.payloads] == expected
    finally:
        gateway.connections.pop("server-01", None)

@pytest.mark.asyncio
async def test_exact_text_edit_preview_and_prepare_are_hash_and_approval_bound(monkeypatch):
    import base64
    import hashlib

    from remote_mcp_commander.gateway.approvals import ApprovalStore
    from remote_mcp_commander.protocol import (
        ExactTextEditBody,
        ExactTextEditPrepareBody,
        FileReadResult,
        ReplacementPrepareResult,
    )

    original = "old\r\n한글"
    path = r"C:\Workspace\source.txt"

    class EditSocket(FakeTransferWebSocket):
        text = original

        async def send_text(self, raw):
            payload = json.loads(raw)
            self.payloads.append(payload)
            rid = payload["request_id"]
            if payload["type"] == "file_read_request":
                data = self.text.encode()
                result = FileReadResult(
                    request_id=rid, path=path, content=self.text, size=len(data),
                    next_offset=len(data), sha256=hashlib.sha256(data).hexdigest(),
                )
            elif payload["type"] == "file_replacement_prepare_request":
                result = ReplacementPrepareResult(
                    request_id=rid, transaction_id="f" * 32, state="prepared",
                )
            else:
                raise AssertionError(payload["type"])
            gateway.connections["server-01"].pending[rid].set_result(result)

    store = ApprovalStore()
    monkeypatch.setattr(gateway, "approval_store", lambda: store)
    records = []
    monkeypatch.setattr(gateway, "audit", lambda event, **kw: records.append(kw))
    monkeypatch.setattr(gateway, "audit_required", lambda event, **kw: records.append(kw))
    ws = EditSocket()
    install_connection(ws)
    body = ExactTextEditBody(
        path=path, expected_sha256=hashlib.sha256(original.encode()).hexdigest(),
        old_text="old", new_text="new",
    )
    try:
        with pytest.raises(HTTPException) as denied:
            await gateway.preview_exact_text_edit("server-01", body, make_settings())
        assert denied.value.status_code == 409 and not ws.payloads
        gateway.connections["server-01"].capabilities = [
            "file.read", "file.replacement.prepare",
        ]
        preview = await gateway.preview_exact_text_edit("server-01", body, make_settings())
        assert preview.replacements == 1
        assert preview.sha256 == hashlib.sha256("new\r\n한글".encode()).hexdigest()
        assert [item["type"] for item in ws.payloads] == ["file_read_request"]
        grant, secret = await store.issue(
            agent_id="server-01", operation="file.replacement.prepare",
            target=preview.approval_target, ttl_s=60,
        )
        approved = ExactTextEditPrepareBody(
            **body.model_dump(), approval_id=grant.approval_id, approval_secret=secret,
        )
        ws.text = "changed"
        with pytest.raises(HTTPException) as stale:
            await gateway.prepare_exact_text_edit("server-01", approved, make_settings())
        assert stale.value.status_code == 422
        ws.text = original
        with pytest.raises(HTTPException) as denied:
            await gateway.prepare_exact_text_edit(
                "server-01", approved.model_copy(update={"new_text": "other"}), make_settings(),
            )
        assert denied.value.status_code == 403
        assert all(item["type"] == "file_read_request" for item in ws.payloads)
        result = await gateway.prepare_exact_text_edit("server-01", approved, make_settings())
        assert result.state == "prepared"
        final = ws.payloads[-1]
        assert final["approved_prepare"] is True and "approval_secret" not in final
        assert base64.b64decode(final["data_base64"]).decode() == "new\r\n한글"
        with pytest.raises(HTTPException) as replay:
            await gateway.prepare_exact_text_edit("server-01", approved, make_settings())
        assert replay.value.status_code == 403
        assert sum(item["type"] == "file_replacement_prepare_request" for item in ws.payloads) == 1
        assert not any("data_base64" in item or "approval_secret" in item for item in records)
    finally:
        gateway.connections.pop("server-01", None)


@pytest.mark.asyncio
async def test_windows_move_plan_is_capability_and_response_bound(monkeypatch):
    from remote_mcp_commander.protocol import WindowsFileMovePlanBody, WindowsFileMovePlanResult

    class MoveSocket(FakeTransferWebSocket):
        wrong = False

        async def send_text(self, raw):
            payload = json.loads(raw)
            self.payloads.append(payload)
            rid = payload["request_id"]
            result = WindowsFileMovePlanResult(
                request_id=rid, source=payload["source"],
                destination=payload["destination"] + ("wrong" if self.wrong else ""),
                plan_sha256="b" * 64, size=3,
            )
            gateway.connections["server-01"].pending[rid].set_result(result)

    ws = MoveSocket()
    install_connection(ws)
    monkeypatch.setattr(gateway, "audit", lambda *args, **kwargs: None)
    body = WindowsFileMovePlanBody(
        source=r"C:\Workspace\source.txt", destination=r"C:\Workspace\new.txt",
        expected_sha256="a" * 64,
    )
    personal = Settings(_env_file=None, operation_mode="personal")
    hardened = Settings(_env_file=None, operation_mode="hardened")
    try:
        with pytest.raises(HTTPException) as denied:
            await gateway.get_windows_file_move_plan("server-01", body, personal)
        assert denied.value.status_code == 409
        gateway.connections["server-01"].capabilities = ["file.windows_move_plan"]
        with pytest.raises(HTTPException) as denied:
            await gateway.get_windows_file_move_plan("server-01", body, hardened)
        assert denied.value.status_code == 403 and not ws.payloads
        result = await gateway.get_windows_file_move_plan("server-01", body, personal)
        assert result.plan_sha256 == "b" * 64 and result.size == 3
        assert ws.payloads[0]["type"] == "file_windows_move_plan_request"
        ws.wrong = True
        with pytest.raises(HTTPException) as denied:
            await gateway.get_windows_file_move_plan("server-01", body, personal)
        assert denied.value.status_code == 502
    finally:
        gateway.connections.pop("server-01", None)
