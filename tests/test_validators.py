"""Validation and normalisation tests."""

from __future__ import annotations

import secrets

import pytest

from pvault.core import validators
from pvault.core.errors import ValidationError
from pvault.core.models import AccountDraft, DEFAULT_CATEGORY


def _strong_master() -> str:
    return f"Vault-{secrets.token_urlsafe(12)}-9x!"


# ------------------------------------------------------------------- emails
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("  Someone@Example.COM ", "someone@example.com"),
        ("a.b+tag@sub.example.co.uk", "a.b+tag@sub.example.co.uk"),
        ("user_name@example-domain.org", "user_name@example-domain.org"),
    ],
)
def test_valid_emails_are_normalised(raw, expected):
    assert validators.normalize_email(raw) == expected


@pytest.mark.parametrize(
    "bad",
    [
        "", "plainaddress", "@example.com", "user@", "user@example", "a b@example.com",
        "user@.com", "user@example..com", ".user@example.com", "user.@example.com",
        "user@-example.com", "user" * 70 + "@example.com", "user@exa\nmple.com",
    ],
)
def test_invalid_emails_are_rejected(bad):
    with pytest.raises(ValueError):
        validators.normalize_email(bad)


def test_emails_are_masked_for_display():
    assert validators.mask_email("someone@example.com") == "so•••@example.com"
    assert validators.mask_email("ab@example.com") == "a•••@example.com"
    assert validators.mask_email("not-an-email") == "•••"


# --------------------------------------------------------------------- URLs
def test_url_normalisation():
    assert validators.normalize_url("") == ""
    assert validators.normalize_url("  ") == ""
    assert validators.normalize_url("example.com") == "https://example.com"
    assert validators.normalize_url("example.com/login?next=1") == "https://example.com/login?next=1"
    assert validators.normalize_url("http://example.com") == "http://example.com"
    assert validators.normalize_url("https://sub.example.co.uk:8443/path") == "https://sub.example.co.uk:8443/path"


@pytest.mark.parametrize(
    "bad",
    [
        "ftp://example.com", "javascript:alert(1)", "https://", "not a url",
        "https://example", "example..com", "https://exa mple.com", "https://" + "a" * 2100 + ".com",
    ],
)
def test_invalid_urls_are_rejected(bad):
    with pytest.raises(ValueError):
        validators.normalize_url(bad)


# ---------------------------------------------------------- master password
def test_strong_master_password_is_accepted():
    assert validators.master_password_problems(_strong_master()) == []


def test_short_master_password_is_rejected():
    problems = validators.master_password_problems("Ab3$xyz")
    assert any("at least" in p for p in problems)


def test_weak_master_password_is_rejected():
    problems = validators.master_password_problems("password12345")
    assert any("too easy to guess" in p for p in problems)


def test_blank_master_password_is_rejected():
    assert validators.master_password_problems("          ") != []
    assert validators.master_password_problems("") != []


def test_overlong_master_password_is_rejected():
    problems = validators.master_password_problems("A1!" + "x" * 1100)
    assert any("at most" in p for p in problems)


# ----------------------------------------------------------------- accounts
def test_valid_draft_is_normalised():
    draft = AccountDraft(
        title="  Example Site  ",
        username="  alice  ",
        password="  spaces are kept  ",
        url="example.com",
        notes="  line one\nline two  ",
        category="Work",
        favorite=True,
    )
    clean = validators.validate_account_draft(draft)
    assert clean.title == "Example Site"
    assert clean.username == "alice"
    assert clean.password == "  spaces are kept  "
    assert clean.url == "https://example.com"
    assert clean.notes == "line one\nline two"
    assert clean.category == "Work"
    assert clean.favorite is True


def test_blank_category_defaults_to_other():
    clean = validators.validate_account_draft(AccountDraft(title="X", category=""))
    assert clean.category == DEFAULT_CATEGORY


def test_invalid_draft_reports_each_field():
    draft = AccountDraft(title="   ", username="u" * 300, password="p" * 1100,
                         url="ftp://bad", notes="n" * 20000, category="Not a category")
    with pytest.raises(ValidationError) as info:
        validators.validate_account_draft(draft)
    errors = info.value.errors
    assert set(errors) == {"title", "username", "password", "url", "notes", "category"}


def test_validation_errors_never_echo_the_password():
    secret = "Zq9!" + secrets.token_urlsafe(8)
    with pytest.raises(ValidationError) as info:
        validators.validate_account_draft(AccountDraft(title="", password=secret + "x" * 1100))
    assert secret not in str(info.value)
    assert secret not in repr(info.value.errors)


def test_empty_password_is_allowed_for_note_only_entries():
    clean = validators.validate_account_draft(AccountDraft(title="Recovery codes note"))
    assert clean.password == ""
