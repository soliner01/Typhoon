import re
import secrets
from pathlib import Path

# Strip trailing 's from possessives so words like "dog's" don't trip up typing or inflate pool size.
_POSSESSIVE_SUFFIX_RE = re.compile(r"'s$", re.IGNORECASE)
_ALPHA_WORD_RE = re.compile(r"^[a-z]+$")


def _clean_word_line(raw_line: str) -> str | None:
    """Normalize a line from the wordlist, strip 's, and keep clean alphabetic words."""
    word = raw_line.strip().lower()
    if not word or word.isdigit():
        return None

    word = _POSSESSIVE_SUFFIX_RE.sub("", word).strip()
    # Stick to plain letters so stray punctuation or numbers don't sneak into word slots.
    if not word or not _ALPHA_WORD_RE.match(word):
        return None

    return word


def load_word_file(word_file: str | Path) -> list[str]:
    """Load a one-word-per-line file, clean/strip 's, and deduplicate while preserving order."""
    path = Path(word_file).expanduser()
    if not path.is_file():
        raise FileNotFoundError(f"Word file not found: '{path}'")

    # dict preserves order and deduplicates so pool size matches actual unique choices.
    unique_words: dict[str, None] = {}
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            cleaned = _clean_word_line(line)
            if cleaned:
                unique_words[cleaned] = None

    words = list(unique_words.keys())
    if not words:
        raise ValueError(f"No valid words found in word file: '{path}'")
    return words


def _generate_digit_separator(min_digits: int, max_digits: int) -> str:
    """Build a digit separator of length min_digits..max_digits, allowing leading zeros."""
    width = min_digits + secrets.randbelow(max_digits - min_digits + 1)
    # Generate character-by-character so leading zeros stay intact (e.g., "042").
    return "".join(secrets.choice("0123456789") for _ in range(width))


def generate_word_password(
    words: list[str],
    word_count: int = 4,
    min_digits: int = 3,
    max_digits: int = 4,
) -> str:
    """
    Join 'word_count' words (at least 3) using digit separators of 'min_digits' to 'max_digits'.
    """
    if not words:
        raise ValueError("Word list cannot be empty.")
    if word_count < 3:
        raise ValueError("Word count must be at least 3.")
    if min_digits < 1 or max_digits < min_digits:
        raise ValueError("Invalid min/max digit separator bounds.")

    chosen_words = [secrets.choice(words) for _ in range(word_count)]
    pieces: list[str] = []

    for idx, word in enumerate(chosen_words):
        pieces.append(word)
        if idx < word_count - 1:
            pieces.append(_generate_digit_separator(min_digits, max_digits))

    return "".join(pieces)
