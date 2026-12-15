import logging

from sfss.logging_setup import audit, redact, setup_logging


def test_redact_masks_github_tokens():
    text = "token gho_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345 and github_pat_11ABCDEFG0123456789_xyz"
    out = redact(text)
    assert "ABCDEFGHIJKLMNOP" not in out
    assert "11ABCDEFG0123456789" not in out
    assert "***REDACTED***" in out


def test_redact_masks_bearer_header():
    out = redact("Authorization: Bearer abcdefghijklmnop123")
    assert "abcdefghijklmnop123" not in out


def test_audit_written_and_redacted(tmp_path):
    log_path = setup_logging(tmp_path / "logs")
    audit("login", "success", user="octocat", note="ghp_SECRETSECRETSECRET123")
    try:
        raise RuntimeError("leaked gho_SHOULDNOTAPPEAR1234567890")
    except RuntimeError:
        logging.getLogger("sfss.test").exception("boom")
    for h in logging.getLogger("sfss").handlers:
        h.flush()
    content = log_path.read_text(encoding="utf-8")
    assert "event=login outcome=success user=octocat" in content
    assert "SECRETSECRET" not in content
    assert "SHOULDNOTAPPEAR" not in content
    assert "RuntimeError" in content  # traceback still recorded


def test_audit_quotes_values_with_spaces(tmp_path):
    log_path = setup_logging(tmp_path / "logs")
    audit("upload", "success", file="my report.pdf")
    for h in logging.getLogger("sfss").handlers:
        h.flush()
    assert 'file="my report.pdf"' in log_path.read_text(encoding="utf-8")
