from remote_mcp_commander.agent.accelerator_reports import (
    MAX_MODELS,
    MAX_REPORT_BYTES,
    parse_nvidia_status,
    parse_ollama_status,
)


def test_ollama_installed_and_loaded_are_distinct():
    report = parse_ollama_status(
        {"version": "0.12.3"},
        {"models": [{"name": "test:1b", "size": 100}, {"name": "test:2b", "size": 200}]},
        {"models": [{"name": "test:1b", "size": 100, "size_vram": 80, "digest": "ignored"}]},
    )
    assert report.state == "complete"
    assert len(report.installed) == 2
    assert report.loaded[0].vram_bytes == 80
    assert "digest" not in report.model_dump_json()


def test_ollama_distinguishes_unavailable_from_empty():
    assert parse_ollama_status(None, None, None).state == "unavailable"
    report = parse_ollama_status({"version": "1.0.0"}, {"models": []}, None)
    assert report.state == "partial"
    assert report.installed_known
    assert not report.loaded_known


def test_ollama_limits_and_invalid_metadata():
    models = [{"name": f"test:{i}", "size": -1} for i in range(MAX_MODELS + 1)]
    report = parse_ollama_status({"version": "1.0.0"}, {"models": models}, {"models": []})
    assert report.state == "partial"
    assert len(report.installed) == MAX_MODELS
    assert report.installed[0].size_bytes is None


def test_nvidia_joins_devices_and_processes_by_uuid():
    report = parse_nvidia_status(
        "0, GPU-abcd, 24576, 8192, 16384\n1, GPU-1234, 8192, 0, 8192\n",
        "GPU-abcd, 123, 4096\nGPU-abcd, 456, 1024\n",
    )
    assert report.state == "complete"
    assert report.devices[0].memory_total_mib == 24576
    assert report.processes[0].gpu_uuid == report.devices[0].uuid
    assert report.processes[1].memory_used_mib == 1024


def test_nvidia_missing_values_are_not_zero():
    report = parse_nvidia_status("0,GPU-abcd,8192,0,8192", "GPU-abcd,12,[N/A]")
    assert report.state == "complete"
    assert report.devices[0].memory_used_mib == 0
    assert report.processes[0].memory_used_mib is None


def test_nvidia_malformed_rows_and_unmatched_gpu():
    report = parse_nvidia_status(
        "0,GPU-abcd,100,200,0\n1,GPU-1234,100,10,90", "GPU-ffff,12,10\nbad"
    )
    assert report.state == "partial"
    assert len(report.devices) == 1
    assert len(report.processes) == 1


def test_nvidia_empty_processes_and_unavailable():
    report = parse_nvidia_status("0,GPU-abcd,100,0,100", "")
    assert report.state == "complete"
    assert report.processes_known
    assert not report.processes
    assert parse_nvidia_status(None, None).state == "unavailable"
    assert parse_nvidia_status("x" * (MAX_REPORT_BYTES + 1), None).state == "invalid"


def test_ollama_optional_model_metadata():
    details = {
        "family": "qwen3", "parameter_size": "35.0B",
        "quantization_level": "Q4_K_M", "parent_model": "/private/model",
    }
    report = parse_ollama_status(
        {"version": "0.12.3"},
        {"models": [{"name": "fixture:35b", "details": details}]},
        {"models": [{
            "name": "fixture:35b", "details": details,
            "context_length": 8192, "size": 200, "size_vram": 100,
        }]},
    )
    assert report.state == "complete"
    assert report.installed[0].family == "qwen3"
    assert report.installed[0].parameter_size == "35.0B"
    assert report.installed[0].quantization_level == "Q4_K_M"
    assert report.installed[0].context_length is None
    assert report.loaded[0].context_length == 8192
    assert "/private/model" not in report.model_dump_json()


def test_ollama_invalid_optional_metadata_is_partial():
    report = parse_ollama_status(
        {"version": "0.12.3"},
        {"models": [{"name": "fixture:1b", "details": {
            "family": "/private/model", "parameter_size": 35,
            "quantization_level": "x" * 33,
        }}]},
        {"models": [{"name": "fixture:1b", "context_length": True}]},
    )
    assert report.state == "partial"
    assert report.installed[0].family is None
    assert report.installed[0].parameter_size is None
    assert report.installed[0].quantization_level is None
    assert report.loaded[0].context_length is None
    assert "/private/model" not in report.model_dump_json()


def test_ollama_missing_optional_metadata_remains_compatible():
    report = parse_ollama_status(
        {"version": "0.12.3"},
        {"models": [{"name": "fixture:1b"}]},
        {"models": [{"name": "fixture:1b"}]},
    )
    assert report.state == "complete"
    assert report.loaded[0].context_length is None
    assert report.loaded[0].quantization_level is None


def test_ollama_zero_context_is_unknown():
    report = parse_ollama_status(
        {"version": "0.12.3"}, {"models": []},
        {"models": [{"name": "fixture:1b", "context_length": 0}]},
    )
    assert report.state == "partial"
    assert report.loaded[0].context_length is None
