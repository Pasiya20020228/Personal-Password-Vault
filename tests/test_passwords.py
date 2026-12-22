"""Password generator and strength estimator tests."""

from __future__ import annotations

import pytest

from pvault.security.passwords import (
    AMBIGUOUS_CHARS,
    DIGITS,
    LOWER,
    MAX_LENGTH,
    MIN_LENGTH,
    STRENGTH_LABELS,
    SYMBOLS,
    UPPER,
    GeneratorOptions,
    estimate_strength,
    generate_password,
)


def test_default_password_has_requested_length_and_all_classes():
    for _ in range(50):
        pw = generate_password()
        assert len(pw) == 20
        assert any(c in LOWER for c in pw)
        assert any(c in UPPER for c in pw)
        assert any(c in DIGITS for c in pw)
        assert any(c in SYMBOLS for c in pw)


def test_generated_passwords_are_unique():
    assert len({generate_password() for _ in range(200)}) == 200


def test_only_selected_classes_are_used():
    pw = generate_password(GeneratorOptions(length=32, use_upper=False, use_lower=True,
                                            use_digits=True, use_symbols=False))
    assert all(c in LOWER + DIGITS for c in pw)
    assert any(c in LOWER for c in pw)
    assert any(c in DIGITS for c in pw)


def test_avoid_ambiguous_removes_confusable_characters():
    opts = GeneratorOptions(length=64, avoid_ambiguous=True)
    for _ in range(50):
        pw = generate_password(opts)
        assert not (set(pw) & AMBIGUOUS_CHARS)


def test_generator_validates_options():
    with pytest.raises(ValueError):
        generate_password(GeneratorOptions(length=MIN_LENGTH - 1))
    with pytest.raises(ValueError):
        generate_password(GeneratorOptions(length=MAX_LENGTH + 1))
    with pytest.raises(ValueError):
        generate_password(GeneratorOptions(length=True))  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        generate_password(GeneratorOptions(
            length=16, use_upper=False, use_lower=False, use_digits=False, use_symbols=False
        ))


def test_boundary_lengths_are_allowed():
    assert len(generate_password(GeneratorOptions(length=MIN_LENGTH))) == MIN_LENGTH
    assert len(generate_password(GeneratorOptions(length=MAX_LENGTH))) == MAX_LENGTH


def test_generator_can_use_an_injected_rng():
    import random

    first = generate_password(GeneratorOptions(length=24, avoid_ambiguous=True), rng=random.Random(1234))
    second = generate_password(GeneratorOptions(length=24, avoid_ambiguous=True), rng=random.Random(1234))
    assert first == second


# ------------------------------------------------------------------ strength
def test_empty_password_is_very_weak():
    result = estimate_strength("")
    assert result.score == 0
    assert result.label == STRENGTH_LABELS[0]
    assert result.entropy_bits == 0


def test_common_password_is_very_weak():
    result = estimate_strength("password")
    assert result.score == 0
    assert result.entropy_bits <= 8
    assert any("commonly used" in s for s in result.suggestions)


def test_common_password_with_decorations_stays_weak():
    for candidate in ("P@ssw0rd", "password123", "Admin123", "Password123Password123"):
        assert estimate_strength(candidate).score <= 1, candidate


def test_repeated_pattern_is_penalised():
    repeated = estimate_strength("abcabcabcabcabcabcabcabc")
    random_like = estimate_strength("k7Qm2Zx9Lp4Rt8Vw3Yb6Nc5H")
    assert repeated.score < random_like.score
    assert any("repeating" in s for s in repeated.suggestions)


def test_single_repeated_character_is_very_weak():
    assert estimate_strength("aaaaaaaaaaaaaaaaaaaa").score == 0


def test_generated_password_is_rated_strong():
    pw = generate_password(GeneratorOptions(length=20))
    assert estimate_strength(pw).score >= 3


def test_longer_password_scores_at_least_as_high():
    short = estimate_strength("k7Qm2Zx9Lp")
    long = estimate_strength("k7Qm2Zx9Lp4Rt8Vw3Yb6Nc5Hq2Ws7Ee")
    assert long.score >= short.score
    assert long.entropy_bits > short.entropy_bits


def test_scores_and_labels_stay_in_range():
    for sample in ("", "a", "abcdefgh", "Hello123", "k7Qm2Zx9Lp4Rt8Vw", "x" * 5):
        result = estimate_strength(sample)
        assert 0 <= result.score <= 4
        assert result.label == STRENGTH_LABELS[result.score]
        assert result.entropy_bits >= 0
