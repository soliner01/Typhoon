import gzip
import math
import re
import string
from pathlib import Path

# Multi-character substitutions run before single-character mapping so substrings like "vv" -> "w" are resolved before individual characters are translated.
_MULTI_LEET_REPLACEMENTS = (
    ("vv", "w"),
    ("|<", "k"),
    ("ph", "f"),
)

_SINGLE_LEET_MAP = str.maketrans({
    "@": "a",
    "3": "e",
    "0": "o",
    "1": "i",
    "!": "i",
    "$": "s",
    "5": "s",
    "7": "t",
})

_COMMON_WEAK_WORDS = frozenset({
    # Common password & authentication words
    "password",
    "passw0rd",
    "passwd",
    "passcode",
    "administrator",
    "changeme",
    "resetme",
    "default",
    "letmein",
    "welcome",
    "access",
    "secret",
    "master",
    "superman",
    "batman",
    "spiderman",
    # Keyboard walks & classic leaked staples
    "qwerty",
    "qwertyuiop",
    "asdfgh",
    "zxcvbn",
    "iloveyou",
    "trustno1",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "basketball",
    "soccer",
    "hockey",
    "sunshine",
    "princess",
    "charlie",
    "donald",
    "michael",
    "ashley",
    "bailey",
    "shadow",
    "buster",
    "jordan",
    "hunter",
    "harley",
    "thomas",
    "robert",
    "daniel",
    "matthew",
    "anthony",
    "andrew",
    "joshua",
    "michelle",
    "jessica",
    "amanda",
    "melissa",
    "nicole",
    "stephanie",
    "samantha",
    "crystal",
    "brittany",
    # Common filler words & seasonal/year templates
    "whatever",
    "nothing",
    "anything",
    "freedom",
    "forever",
    "computer",
    "internet",
    "security",
    "network",
    "system",
    "spring",
    "summer",
    "autumn",
    "winter",
    "january",
    "february",
    "monday",
    "friday",
    "weekend",
    "holiday",
})

# Map ratings to numbers to easily cap password scores later.
_RATING_ORDER = {
    "WEAK": 0,
    "MODERATE": 1,
    "STRONG": 2,
    "VERY STRONG": 3,
}

_INDEX_TO_RATING = {v: k for k, v in _RATING_ORDER.items()}


def _cap_rating(current: str, max_allowed: str) -> str:
    """Keep 'current' from going above 'max_allowed'."""
    capped_level = min(_RATING_ORDER[current], _RATING_ORDER[max_allowed])
    return _INDEX_TO_RATING[capped_level]


def _normalize_leet(text: str) -> str:
    """Turn potential leetspeak into plain lowercase letters."""
    value = text.lower()
    for src, dst in _MULTI_LEET_REPLACEMENTS:
        value = value.replace(src, dst)
    return value.translate(_SINGLE_LEET_MAP)


def _has_common_leet_word(password: str) -> bool:
    """Look for weak words (exact or tacked onto a prefix/suffix) after leetspeak cleanup."""
    normalized = _normalize_leet(password)
    # Split on non-letters so symbols or digits around a word don't hide it.
    tokens = [token for token in re.split(r"[^a-z]+", normalized) if token]
    for token in tokens:
        if len(token) < 4:
            continue
        for word in _COMMON_WEAK_WORDS:
            if len(word) >= 4 and (
                token == word
                or token.startswith(word)
                or token.endswith(word)
            ):
                return True
    return False


def _build_sequences(min_len: int = 3) -> set[str]:
    """Build forward and backward chunks for numbers, letters, and keyboard rows."""
    bases = [
        "01234567890", # Includes a 0 at the end for cases such as "890"
        "abcdefghijklmnopqrstuvwxyz",
        "qwertyuiop",
        "asdfghjkl",
        "zxcvbnm",
    ]
    sequences: set[str] = set()
    for base in bases:
        for seq in (base, base[::-1]):
            for i in range(len(seq) - min_len + 1):
                sequences.add(seq[i : i + min_len])
    return sequences


_SEQUENCES = _build_sequences(min_len=3)


def _has_sequence(text: str) -> bool:
    """Check both raw and leetspeak-normalized text for sequential runs."""
    lowered = text.lower()
    normalized = _normalize_leet(text)
    # Check both versions so things like "qw3r" still get caught alongside "qwer".
    for candidate in {lowered, normalized}:
        if any(seq in candidate for seq in _SEQUENCES):
            return True
    return False


def _open_wordlist(path: Path):
    """Open .txt or .gz wordlists as latin-1 so weird bytes in old dumps don't blow up."""
    if path.suffix == ".gz":
        return gzip.open(path, mode="rt", encoding="latin-1", errors="ignore")
    return path.open("r", encoding="latin-1", errors="ignore")


def is_in_wordlist_dir(password, wordlist_dir=None, recursive=False):
    """
    Checks whether password (case-insensitive) appears in a single wordlist
    file or in .txt / .gz wordlist files inside wordlist_dir.
    When recursive is False (default), only files directly inside wordlist_dir
    are checked; when True, nested subdirectories are also searched.
    Returns (found: bool, warning: str | None).
    """
    if not wordlist_dir or not password:
        return False, None

    target_path = Path(wordlist_dir).expanduser()

    if target_path.is_file():
        wordlist_files = [target_path]
    elif target_path.is_dir():
        candidates = target_path.rglob("*") if recursive else target_path.iterdir()
        wordlist_files = sorted(
            p for p in candidates
            if p.is_file() and p.suffix in (".txt", ".gz")
        )
        if not wordlist_files:
            scope = "recursively in" if recursive else "in"
            return False, f"No .txt or .gz wordlist files found {scope} '{target_path}'."
    else:
        return False, f"Wordlist path not found: '{target_path}'."

    target_lower = password.lower()
    warnings: list[str] = []

    for wl_file in wordlist_files:
        try:
            # Read one line at a time so huge wordlists don't eat all our RAM.
            with _open_wordlist(wl_file) as f:
                for line in f:
                    if line.rstrip("\r\n").lower() == target_lower:
                        return True, None
        except OSError as exc:
            # Note unreadable files and keep scanning the rest.
            warnings.append(f"Unable to read wordlist '{wl_file}': {exc}")

    return False, "; ".join(warnings) if warnings else None


def analyze_password(password, wordlist_dir=None, recursive=False):
    """
    Analyzes a password locally against security best practices,
    estimated pool entropy, character class requirements, common patterns,
    and optional wordlists.
    """
    results = {
        "score": 0,
        "rating": "WEAK",
        "entropy_bits": 0.0,
        "pool_entropy_bits": 0.0,
        "length": len(password) if password is not None else 0,
        "checks": [],
        "recommendations": [],
    }

    if not password:
        results["recommendations"].append("Password cannot be empty.")
        return results

    # 1. Length Check (Best Practice: Minimum 16)
    if len(password) >= 16:
        results["checks"].append("[PASS] Meets minimum length requirement (16+ characters).")
        results["score"] += 30
    else:
        results["checks"].append(
            f"[FAIL] Too short ({len(password)} chars). Best practice is minimum 16."
        )
        results["recommendations"].append("Increase password length to at least 16 characters.")

    # 2. Character Class Checks (Uppercase, Lowercase, Number, Special)
    has_upper = any(c.isupper() for c in password)
    has_lower = any(c.islower() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_special = any(c in string.punctuation for c in password)

    classes_present = sum([has_upper, has_lower, has_digit, has_special])

    if has_upper:
        results["checks"].append("[PASS] Contains uppercase letters.")
    else:
        results["checks"].append("[FAIL] Missing uppercase letters.")
        results["recommendations"].append("Add at least one uppercase letter (A-Z).")

    if has_lower:
        results["checks"].append("[PASS] Contains lowercase letters.")
    else:
        results["checks"].append("[FAIL] Missing lowercase letters.")
        results["recommendations"].append("Add at least one lowercase letter (a-z).")

    if has_digit:
        results["checks"].append("[PASS] Contains numbers.")
    else:
        results["checks"].append("[FAIL] Missing numbers.")
        results["recommendations"].append("Add at least one numeric digit (0-9).")

    if has_special:
        results["checks"].append("[PASS] Contains special characters/symbols.")
    else:
        results["checks"].append("[FAIL] Missing special characters.")
        results["recommendations"].append("Add at least one special symbol (!@#$%^&*...).")

    # Only award the full-coverage bonus if all four character types are present.
    if classes_present == 4:
        results["score"] += 25

    # 3. Pool Size & Estimated Character-Pool Entropy Calculation
    # Rough estimate assuming uniform random picks from whichever character sets are used.
    pool_size = 0
    if has_lower:
        pool_size += 26
    if has_upper:
        pool_size += 26
    if has_digit:
        pool_size += 10
    if has_special:
        pool_size += 32

    if pool_size > 0:
        pool_entropy = round(len(password) * math.log2(pool_size), 2)
        results["entropy_bits"] = pool_entropy
        results["pool_entropy_bits"] = pool_entropy

        if pool_entropy >= 75:
            results["checks"].append(
                f"[PASS] High estimated pool entropy ({pool_entropy} bits). Strong brute-force resistance if random."
            )
            results["score"] += 45
        elif pool_entropy >= 64:
            results["checks"].append(
                f"[WARN] Moderate estimated pool entropy ({pool_entropy} bits). Higher is safer."
            )
            results["score"] += 25
            results["recommendations"].append(
                "Increase estimated pool entropy by adding length or mixing more character types."
            )
        else:
            results["checks"].append(
                f"[FAIL] Low estimated pool entropy ({pool_entropy} bits). Vulnerable to offline cracking."
            )
            results["score"] += 10
            results["recommendations"].append(
                "Significantly increase length or complexity to raise estimated pool entropy."
            )

    # 4. Pattern & Weakness Heuristics
    has_sequence = _has_sequence(password)
    has_weak_word = _has_common_leet_word(password)

    if has_sequence:
        results["checks"].append(
            "[FAIL] Contains sequential keyboard, number, or letter walks (rating capped at STRONG)."
        )
        results["recommendations"].append(
            "Avoid predictable sequences like '123', '321', 'qwerty', or leetspeak variants like 'qw3r'."
        )
        results["score"] = max(0, results["score"] - 15)

    if has_weak_word:
        results["checks"].append(
            "[FAIL] Contains a common weak word or leetspeak variation (rating capped at MODERATE)."
        )
        results["recommendations"].append(
            "Avoid common words, names, seasonal terms, or predictable leetspeak substitutions."
        )
        results["score"] = max(0, results["score"] - 20)

    # Catch 3+ identical characters in a row like "aaa" or "999".
    if re.search(r"(.)\1{2,}", password):
        results["checks"].append("[FAIL] Contains repeated consecutive characters.")
        results["recommendations"].append("Remove repetitive character clusters.")
        results["score"] = max(0, results["score"] - 10)

    # 5. Wordlist Check (Single File or Directory of .txt/.gz Lists)
    found_in_list, wl_warning = is_in_wordlist_dir(
        password, wordlist_dir, recursive=recursive
    )
    if found_in_list:
        wl_target = Path(wordlist_dir).expanduser()
        results["checks"].append(
            f"[FAIL] Found in provided wordlist(s) ('{wl_target}')."
        )
        results["recommendations"].append(
            "Choose a unique password not present in known leaked password lists."
        )
        # If a word is in the wordlist, the score is set to 0
        results["score"] = 0
    elif wl_warning:
        results["checks"].append(f"[WARN] {wl_warning}")
    elif wordlist_dir:
        wl_target = Path(wordlist_dir).expanduser()
        results["checks"].append(
            f"[PASS] Not found in provided wordlist(s) ('{wl_target}')."
        )

    # Final Rating Categorization
    if found_in_list:
        rating = "WEAK"
    elif results["score"] >= 90:
        rating = "VERY STRONG"
    elif results["score"] >= 70:
        rating = "STRONG"
    elif results["score"] >= 45:
        rating = "MODERATE"
    else:
        rating = "WEAK"

    # Apply strength caps at the end so a long password with a weak word or sequence can't be rated too highly.
    if not found_in_list:
        if has_sequence:
            rating = _cap_rating(rating, "STRONG")
        if has_weak_word:
            rating = _cap_rating(rating, "MODERATE")

    results["rating"] = rating
    return results
