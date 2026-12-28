import secrets
import string

# Defined set of ambiguous characters.
_AMBIGUOUS_CHARS = set("IlO01|`")


def _strip_chars(chars: str, excluded: set[str]) -> str:
    # Remove any characters in 'excluded' from 'chars'.
    return "".join(c for c in chars if c not in excluded)


def generate_random_password(length=16, exclude_ambiguous=False):
    """
    Generates a cryptographically secure random password.
    Enforces a strict minimum length of 8 characters.
    Guarantees at least 1 uppercase, 1 lowercase, 1 digit, and 1 special character.
    If exclude_ambiguous is True, removes visually ambiguous characters from _AMBIGUOUS_CHARS.
    """
    # Force at least 8 characters so there's room for one of each required class (and so it's not pitifully weak).
    if length < 8:
        length = 8

    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = string.punctuation

    if exclude_ambiguous:
        upper = _strip_chars(upper, _AMBIGUOUS_CHARS)
        lower = _strip_chars(lower, _AMBIGUOUS_CHARS)
        digits = _strip_chars(digits, _AMBIGUOUS_CHARS)
        symbols = _strip_chars(symbols, _AMBIGUOUS_CHARS)

    # Pick one from each required group first, then fill the rest from the combined pool.
    password_chars = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]

    all_pool = upper + lower + digits + symbols

    for _ in range(length - 4):
        password_chars.append(secrets.choice(all_pool))

    # Shuffle with SystemRandom so the required characters aren't always in the same spots.
    secrets.SystemRandom().shuffle(password_chars)

    return "".join(password_chars)
