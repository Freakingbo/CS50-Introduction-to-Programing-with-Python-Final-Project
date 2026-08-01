from datetime import datetime
from project import parse_log_line, aggregate_stats, detect_anomalies

def test_parse_log_line_valid():
    line = '83.149.9.216 - - [17/May/2015:10:05:03 +0000] "GET /path/to/file.png HTTP/1.1" 200 203023 "http://example.com/" "Mozilla/5.0"'
    result = parse_log_line(line)
    assert result["ip"] == "83.149.9.216"
    assert result["method"] == "GET"
    assert result["path"] == "/path/to/file.png"
    assert result["status_code"] == 200
    assert result["bytes"] == 203023
    assert result["referrer"] == "http://example.com/"
    assert result["user_agent"] == "Mozilla/5.0"
    assert isinstance(result["timestamp"], datetime)
    assert result["timestamp"].hour == 10

def test_parse_log_line_malformed():
    assert parse_log_line("this is not a valid log line") is None

def test_aggregate_stats():
    entries = [
        {"ip": "1.1.1.1", "path": "/home", "status_code": 200, "timestamp": datetime(2015, 5, 17, 10, 0, 0)},
        {"ip": "1.1.1.1", "path": "/home", "status_code": 200, "timestamp": datetime(2015, 5, 17, 10, 5, 0)},
        {"ip": "2.2.2.2", "path": "/login", "status_code": 404, "timestamp": datetime(2015, 5, 17, 11, 0, 0)},
    ]
    result = aggregate_stats(entries, top_n = 5)
    assert result["top_ips"][0] == ("1.1.1.1", 2)
    assert result["status_distribution"]["2xx"] == 2
    assert result["status_distribution"]["4xx"] == 1
    assert result["hourly_counts"][10] == 2
    assert result["hourly_counts"][11] == 1

def test_detect_anomalies():
    entries = [
        {"ip": "9.9.9.9", "status_code": 404},
        {"ip": "9.9.9.9", "status_code": 404},
        {"ip": "9.9.9.9", "status_code": 404},
        {"ip": "9.9.9.9", "status_code": 404},
        {"ip": "9.9.9.9", "status_code": 200},
        {"ip": "1.1.1.1", "status_code": 200},
        {"ip": "1.1.1.1", "status_code": 200},
        {"ip": "1.1.1.1", "status_code": 200},
        {"ip": "1.1.1.1", "status_code": 200},
        {"ip": "1.1.1.1", "status_code": 200},
    ]
    flagged = detect_anomalies(entries, min_requests=5, rate_threshold=40.0)
    assert "9.9.9.9" in flagged
    assert "1.1.1.1" not in flagged

