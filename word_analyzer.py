import math
import re
from pathlib import Path

if __package__:
    from .character_analyzer import is_in_wordlist_dir
    from .word_generator import load_word_file
else:
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from character_analyzer import is_in_wordlist_dir
    from word_generator import load_word_file

_TRIVIAL_DIGIT_RUNS = {
    "000",
    "111",
    "222",
    "333",
    "444",
    "555",
    "666",
    "777",
    "888",
    "999",
    "123",
    "1234",
    "12345",
    "012",
    "987",
    "321",
}


def _split_words_and_digits(password: str) -> tuple[list[str], list[str]] | None:
    """
    Break a word+digit password into (words, digit_runs).
    Returns None if the structure doesn't match alternating words and digit blocks.
    """
    if not re.fullmatch(r"[A-Za-z0-9]+", password):
        return None

    tokens = re.findall(r"[A-Za-z]+|[0-9]+", password)
    # Need at least 3 words and 2 digit blocks -> at least 5 alternating tokens.
    if len(tokens) < 5 or len(tokens) % 2 == 0:
        return None

    words: list[str] = []
    digit_runs: list[str] = []
    for idx, tok in enumerate(tokens):
        if idx % 2 == 0:
            if not tok.isalpha():
                return None
            words.append(tok.lower())
        else:
            if not tok.isdigit():
                return None
            digit_runs.append(tok)

    if len(words) < 3 or len(digit_runs) != len(words) - 1:
        return None

    return words, digit_runs


def _has_trivial_digit_run(digit_runs: list[str]) -> bool:
    """Return True if any digit separator is a repeated digit or common sequence."""
    for run in digit_runs:
        if run in _TRIVIAL_DIGIT_RUNS:
            return True
        if len(run) >= 3 and len(set(run)) == 1:
            return True
    return False


def analyze_word_password(
    password: str,
    word_file: str | Path,
    wordlist_dir: str | Path | None = None,
    recursive: bool = False,
) -> dict:
    """
    Evaluate a multi-word + digit-separator password using a passphrase-specific
    scoring model (45 pts entropy, 35 pts word count, 20 pts digit separators),
    cleaned word pool stats, and an optional weak-word list.
    """
    results = {
        "score": 0,
        "rating": "WEAK",
        "entropy_bits": 0.0,
        "word_count": 0,
        "pool_size": 0,
        "digit_lengths": [],
        "checks": [],
        "recommendations": [],
    }

    if not password:
        results["recommendations"].append("Password cannot be empty.")
        return results

    # Use the cleaned, deduplicated pool size so entropy matches what the generator picks from.
    pool_words = load_word_file(word_file)
    pool_size = len(pool_words)
    pool_set = set(pool_words)
    results["pool_size"] = pool_size

    parsed = _split_words_and_digits(password)
    if parsed is None:
        results["checks"].append(
            "[FAIL] Expected 3+ words separated by digit blocks (e.g., word123word456word)."
        )
        results["recommendations"].append(
            "Format the password as words separated by numbers (at least 3 words)."
        )
        return results

    words, digit_runs = parsed
    word_count = len(words)
    digit_lengths = [len(d) for d in digit_runs]
    results["word_count"] = word_count
    results["digit_lengths"] = digit_lengths

    # 1. Word count (35 pts max): 4+ words is the primary passphrase target.
    if word_count >= 4:
        results["checks"].append(f"[PASS] Uses {word_count} words (4+ recommended).")
        results["score"] += 35
    else:
        results["checks"].append(
            f"[WARN] Uses {word_count} words (4+ recommended for stronger entropy)."
        )
        results["score"] += 15
        results["recommendations"].append("Use 4 or more words for stronger passphrase entropy.")

    # 2. Digit separator quality (20 pts max): width >= 3 and non-trivial sequences.
    min_digits = min(digit_lengths)
    max_digits = max(digit_lengths)
    trivial_digits = _has_trivial_digit_run(digit_runs)
    if min_digits < 3:
        results["checks"].append(
            f"[FAIL] Short digit separator detected ({min_digits} digit(s); 3+ recommended)."
        )
        results["recommendations"].append("Use at least 3 digits per separator.")
        results["score"] += 5
    elif trivial_digits:
        results["checks"].append(
            f"[WARN] Digit separators have {min_digits}-{max_digits} digits, but include a repeated or sequential block."
        )
        results["recommendations"].append(
            "Avoid repeated digits (like 000 or 777) or sequential runs (like 123)."
        )
        results["score"] += 10
    else:
        results["checks"].append(
            f"[PASS] Digit separators have {min_digits}-{max_digits} non-trivial digits (3+ per gap)."
        )
        results["score"] += 20

    # 3. Estimated entropy (45 pts max): word pool + digit blocks (leading zeros allowed).
    word_entropy = word_count * math.log2(pool_size)
    if min_digits == max_digits:
        digit_entropy = len(digit_runs) * (min_digits * math.log2(10))
        width_desc = f"fixed {min_digits}-digit separators"
    else:
        # Infer min/max digit width from observed separators when generator bounds aren't passed.
        gap_options = sum(10 ** d for d in range(min_digits, max_digits + 1))
        digit_entropy = len(digit_runs) * math.log2(gap_options)
        width_desc = f"inferred {min_digits}-{max_digits} digit separators"

    total_entropy = round(word_entropy + digit_entropy, 2)
    results["entropy_bits"] = total_entropy

    if total_entropy >= 75:
        results["checks"].append(
            f"[PASS] High estimated entropy ({total_entropy} bits; {width_desc})."
        )
        results["score"] += 45
    elif total_entropy >= 55:
        results["checks"].append(
            f"[WARN] Moderate estimated entropy ({total_entropy} bits; {width_desc})."
        )
        results["score"] += 25
        results["recommendations"].append(
            "Add more words or longer digit separators to boost entropy."
        )
    else:
        results["checks"].append(
            f"[FAIL] Low estimated entropy ({total_entropy} bits; {width_desc})."
        )
        results["score"] += 8
        results["recommendations"].append(
            "Use a larger word pool, more words, or longer digit separators."
        )

    # 4. Word pool membership check (informational / warning only; does not alter score).
    missing_words = [w for w in words if w not in pool_set]
    if not missing_words:
        results["checks"].append(
            f"[PASS] All {word_count} words found in cleaned word file ({pool_size} unique words)."
        )
    else:
        results["checks"].append(
            f"[WARN] Words not in provided word file: {', '.join(missing_words)} "
            f"(estimated entropy uses the word file's pool size and therefore may not reflect the true selection pool)."
        )
        results["recommendations"].append(
            "Verify the word file matches the pool used to generate the password if you want pool-based entropy to reflect the actual choices."
        )

    # 5. Individual word check against --wordlist-dir (skipping standalone digit blocks).
    matched_words: list[str] = []
    wl_warnings: list[str] = []

    if wordlist_dir:
        # Deduplicate while preserving order so each word is only scanned once.
        for word in dict.fromkeys(words):
            found, warning = is_in_wordlist_dir(
                word, wordlist_dir, recursive=recursive
            )
            if found:
                matched_words.append(word)
            if warning and warning not in wl_warnings:
                wl_warnings.append(warning)

        wl_target = Path(wordlist_dir).expanduser()

        if matched_words:
            results["checks"].append(
                f"[FAIL] Word(s) found in wordlist ('{wl_target}'): {', '.join(matched_words)}."
            )
            results["recommendations"].append(
                "Replace common or leaked words with less predictable words."
            )
            results["score"] = max(0, results["score"] - (20 * len(matched_words)))

        for warning in wl_warnings:
            results["checks"].append(f"[WARN] {warning}")

        if not matched_words and not wl_warnings:
            results["checks"].append(
                f"[PASS] No individual words matched wordlist ('{wl_target}')."
            )

    if results["score"] >= 90:
        rating = "VERY STRONG"
    elif results["score"] >= 70:
        rating = "STRONG"
    elif results["score"] >= 45:
        rating = "MODERATE"
    else:
        rating = "WEAK"

    rating_order = ["WEAK", "MODERATE", "STRONG", "VERY STRONG"]

    # Cap at MODERATE for 1 matched word, and WEAK for 2 or more matched words.
    if len(matched_words) >= 2:
        rating = min(rating, "WEAK", key=rating_order.index)
    elif len(matched_words) == 1:
        rating = min(rating, "MODERATE", key=rating_order.index)

    results["rating"] = rating
    return results
