"""Normalize already-authorized read-only accelerator status reports.

This module performs no I/O, command execution, model loading or network calls.
"""
from __future__ import annotations

import csv
import re
from io import StringIO
from itertools import islice
from typing import Annotated, Literal

from pydantic import BaseModel, Field, StrictInt

MAX_REPORT_BYTES = 65536
MAX_ROWS = 128
MAX_MODELS = 64
Number = Annotated[StrictInt, Field(ge=0, le=2**63 - 1)]
Status = Literal["complete", "partial", "invalid", "unavailable"]
MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@+-]{0,191}")
UUID = re.compile(r"GPU-[A-Fa-f0-9-]{1,64}")
VERSION = re.compile(r"[0-9]{1,5}(?:\.[0-9]{1,5}){1,3}(?:[-+][A-Za-z0-9.-]{1,32})?")


class OllamaModelStatus(BaseModel):
    name: str = Field(max_length=192)
    size_bytes: Number | None = None
    vram_bytes: Number | None = None
    family: str | None = Field(default=None, max_length=64)
    parameter_size: str | None = Field(default=None, max_length=32)
    quantization_level: str | None = Field(default=None, max_length=32)
    context_length: Number | None = None


class OllamaStatus(BaseModel):
    state: Status
    server_version: str | None = None
    installed: list[OllamaModelStatus] = Field(default_factory=list, max_length=MAX_MODELS)
    loaded: list[OllamaModelStatus] = Field(default_factory=list, max_length=MAX_MODELS)
    installed_known: bool = False
    loaded_known: bool = False


class GPUStatus(BaseModel):
    index: Number
    uuid: str
    memory_total_mib: Number | None = None
    memory_used_mib: Number | None = None
    memory_free_mib: Number | None = None


class GPUProcessStatus(BaseModel):
    gpu_uuid: str
    pid: Annotated[StrictInt, Field(gt=0, le=2**32 - 1)]
    memory_used_mib: Number | None = None


class NvidiaStatus(BaseModel):
    state: Status
    devices: list[GPUStatus] = Field(default_factory=list, max_length=MAX_ROWS)
    processes: list[GPUProcessStatus] = Field(default_factory=list, max_length=MAX_ROWS)
    devices_known: bool = False
    processes_known: bool = False


def _uint(value):
    if type(value) is int and 0 <= value <= 2**63 - 1:
        return value
    return None


def _models(payload: object, *, loaded: bool):
    if not isinstance(payload, dict) or not isinstance(payload.get("models"), list):
        return [], False, True
    models = payload["models"]
    items = []
    clipped = len(models) > MAX_MODELS
    seen = set()
    for model in models[:MAX_MODELS]:
        if not isinstance(model, dict):
            clipped = True
            continue
        name = model.get("name", model.get("model"))
        if not isinstance(name, str) or not MODEL.fullmatch(name) or name in seen:
            clipped = True
            continue
        seen.add(name)
        size = _uint(model.get("size"))
        vram = _uint(model.get("size_vram")) if loaded else None
        if model.get("size") is not None and size is None:
            clipped = True
        if loaded and model.get("size_vram") is not None and vram is None:
            clipped = True
        details = model.get("details")
        if details is not None and not isinstance(details, dict):
            clipped = True
        details = details if isinstance(details, dict) else {}
        fields = {}
        for key, pattern in (
            ("family", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}"),
            ("parameter_size", r"[0-9]{1,12}(?:\.[0-9]{1,8})?[KMBT]?"),
            ("quantization_level", r"[A-Za-z0-9][A-Za-z0-9_.-]{0,31}"),
        ):
            value = details.get(key)
            if value is None or value == "":
                continue
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                clipped = True
                continue
            fields[key] = value
        context = _uint(model.get("context_length")) if loaded else None
        if loaded and model.get("context_length") is not None and (
            context is None or context == 0
        ):
            clipped = True
            context = None
        items.append(OllamaModelStatus(
            name=name, size_bytes=size, vram_bytes=vram, context_length=context,
            **fields,
        ))
    return items, True, clipped


def parse_ollama_status(version: object, tags: object, ps: object) -> OllamaStatus:
    """Parse only /api/version, /api/tags and /api/ps response objects."""
    ver = version.get("version") if isinstance(version, dict) else None
    ver = ver if isinstance(ver, str) and VERSION.fullmatch(ver) else None
    installed, ik, ic = _models(tags, loaded=False)
    loaded, lk, lc = _models(ps, loaded=True)
    state = "complete" if ver and ik and lk and not ic and not lc else "partial"
    if not ver and not ik and not lk:
        state = "unavailable" if version is tags is ps is None else "invalid"
    return OllamaStatus(
        state=state, server_version=ver, installed=installed, loaded=loaded,
        installed_known=ik, loaded_known=lk,
    )


def _csv_rows(text: str | None):
    if text is None:
        return [], False, False
    if len(text) > MAX_REPORT_BYTES or len(text.encode("utf-8")) > MAX_REPORT_BYTES:
        return [], False, True
    try:
        rows = list(islice(csv.reader(StringIO(text), strict=True), MAX_ROWS + 1))
    except csv.Error:
        return [], False, True
    return [row for row in rows[:MAX_ROWS] if any(v.strip() for v in row)], True, (
        len(rows) > MAX_ROWS
    )


def _csv_uint(value: str):
    value = value.strip()
    if value.lower() in {"n/a", "[n/a]", "not supported", "[not supported]"}:
        return None, True
    if not re.fullmatch(r"[0-9]{1,19}", value):
        return None, False
    number = _uint(int(value))
    return number, number is not None


def parse_nvidia_status(
    devices_csv: str | None, processes_csv: str | None
) -> NvidiaStatus:
    """Parse explicit no-header, no-units GPU and compute-process CSV reports.

    Device columns: index,uuid,memory.total,memory.used,memory.free.
    Process columns: gpu_uuid,pid,used_gpu_memory.
    Missing/unsupported metrics are never interpreted as zero.
    """
    devices: list[GPUStatus] = []
    processes: list[GPUProcessStatus] = []
    rows, dk, cut_devices = _csv_rows(devices_csv)
    seen_devices = set()
    for row in rows:
        if len(row) != 5:
            cut_devices = True
            continue
        index, _ = _csv_uint(row[0])
        uuid = row[1].strip()
        if index is None or not UUID.fullmatch(uuid) or uuid in seen_devices:
            cut_devices = True
            continue
        seen_devices.add(uuid)
        metrics = [_csv_uint(x) for x in row[2:]]
        cut_devices |= not all(valid for _, valid in metrics)
        total, used, free = (value for value, _ in metrics)
        if total is not None and any(v is not None and v > total for v in (used, free)):
            cut_devices = True
            continue
        devices.append(GPUStatus(
            index=index, uuid=uuid, memory_total_mib=total,
            memory_used_mib=used, memory_free_mib=free,
        ))

    rows, pk, cut_processes = _csv_rows(processes_csv)
    seen_processes = set()
    for row in rows:
        if len(row) != 3:
            cut_processes = True
            continue
        uuid = row[0].strip()
        pid, _ = _csv_uint(row[1])
        if not UUID.fullmatch(uuid) or pid is None or not 0 < pid <= 2**32 - 1:
            cut_processes = True
            continue
        if (uuid, pid) in seen_processes:
            cut_processes = True
            continue
        seen_processes.add((uuid, pid))
        used, valid = _csv_uint(row[2])
        cut_processes |= not valid
        if dk and uuid not in seen_devices:
            cut_processes = True
        processes.append(GPUProcessStatus(gpu_uuid=uuid, pid=pid, memory_used_mib=used))

    state = "complete" if dk and pk and not cut_devices and not cut_processes else "partial"
    if not dk and not pk:
        state = "unavailable" if devices_csv is processes_csv is None else "invalid"
    return NvidiaStatus(
        state=state, devices=devices, processes=processes,
        devices_known=dk, processes_known=pk,
    )
