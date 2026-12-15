
from src.collector import parse_auth_log_line


def test_parse_failed_password():
    line = (
        "2026-12-15T13:57:53.827082+00:00 "
        "DESKTOP sshd-session[3383]: "
        "Failed password for invalid user testuser "
        "from 127.0.0.1 port 59026 ssh2"
    )

    event = parse_auth_log_line(line)

    assert event["event"] == "failed_login"
    assert event["username"] == "testuser"
    assert event["src_ip"] == "127.0.0.1"
    assert event["src_port"] == 59026


def test_parse_invalid_user():
    line = (
        "2026-12-15T13:57:34.010766+00:00 "
        "DESKTOP sshd-session[3383]: "
        "Invalid user testuser from 127.0.0.1 port 59026"
    )

    event = parse_auth_log_line(line)

    assert event["event"] == "invalid_user"
    assert event["username"] == "testuser"
    assert event["src_ip"] == "127.0.0.1"


def test_ignore_unrelated_log():
    line = (
        "2026-12-15T10:17:01.111245+00:00 "
        "DESKTOP CRON[1718]: session opened for user root"
    )

    event = parse_auth_log_line(line)

    assert event is None

