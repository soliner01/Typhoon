#!/usr/bin/env python3

import argparse
import getpass
import sys
from pathlib import Path

# Works when run directly as a script (./typhoon.py, python3 typhoon.py, etc.).
if __package__:
    from .character_analyzer import analyze_password
    from .character_generator import generate_random_password
    from .word_analyzer import analyze_word_password
    from .word_generator import generate_word_password, load_word_file
else:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from character_analyzer import analyze_password
    from character_generator import generate_random_password
    from word_analyzer import analyze_word_password
    from word_generator import generate_word_password, load_word_file

# ANSI Color Codes for Terminal Styling
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
RESET = "\033[0m"

BANNER = r"""
  _______           _
 |__   __|         | |
    | |_   _ _ __  | |__   ___   ___  _ __
    | | | | | '_ \ | '_ \ / _ \ / _ \| '_ \
    | | |_| | |_) || | | | (_) | (_) | | | |
    |_|\__, | .__/ |_| |_|\___/ \___/|_| |_|
        __/ | |
       |___/|_|    Local Password Suite v1.1.0 Beta 4
"""


def print_colored_check(check_text):
    """Prints diagnostic checks with appropriate ANSI colors based on prefix."""
    if "[PASS]" in check_text:
        print(f"  {GREEN}{check_text}{RESET}")
    elif "[FAIL]" in check_text:
        print(f"  {RED}{check_text}{RESET}")
    elif "[WARN]" in check_text:
        print(f"  {YELLOW}{check_text}{RESET}")
    else:
        print(f"  {check_text}")


def _rating_color(rating: str) -> str:
    """Returns ANSI color for a given password rating."""
    if rating in ("VERY STRONG", "STRONG"):
        return GREEN
    if rating == "MODERATE":
        return YELLOW
    return RED


def _read_password_from_stdin() -> str | None:
    # Preserve intentional spaces; strip only line-ending characters.
    try:
        return sys.stdin.readline().rstrip("\r\n")
    except (EOFError, OSError, KeyboardInterrupt):
        return None


def _resolve_password_input(args) -> str | None:
    # Figure out where the password is coming from: CLI arg, --stdin, or getpass.
    # Don't guess if the user passed both a positional password and --stdin.
    if args.password is not None and args.stdin:
        print(
            f"\n{RED}Error: Provide either a positional password argument or --stdin, not both.{RESET}",
            file=sys.stderr,
        )
        return None

    if args.password is not None:
        print(
            f"\n{YELLOW}Warning: Passing passwords on the command line may record them in shell history.{RESET}"
        )
        return args.password

    if args.stdin:
        password = _read_password_from_stdin()
        if password is None:
            print(
                f"\n{RED}Error: Failed to read password from standard input.{RESET}",
                file=sys.stderr,
            )
        return password

    # Fall back to getpass only in an interactive terminal; piped input needs --stdin.
    if sys.stdin.isatty():
        try:
            return getpass.getpass("Enter password to analyze: ")
        except (EOFError, OSError, KeyboardInterrupt):
            return None

    print(
        f"\n{RED}Error: Standard input is not a TTY. Pass a password argument or use --stdin.{RESET}",
        file=sys.stderr,
    )
    return None


def main():
    # Shared options that work at the top level and on subcommands.
    common_parser = argparse.ArgumentParser(add_help=False)
    common_parser.add_argument(
        "--no-banner",
        action="store_true",
        help="Suppress the ASCII banner output",
    )

    parser = argparse.ArgumentParser(
        prog="typhoon",
        add_help=False,
        parents=[common_parser],
        description=(
            "Typhoon: Local CLI Password Generator & Analyzer\n"
            "Generates random-character and word+digit passwords using Python's 'secrets'\n"
            "module and evaluates password strength locally."
        ),
        epilog=(
            "Subcommand options:\n"
            "  'generate'       Random-character password (-l/--length, --exclude-ambiguous)\n"
            "  'analyze'        Random-character strength audit ([password], --stdin, --wordlist-dir)\n"
            "  'generate-words' Word+digit password from a word file (-w, -c/--words, --min-digits, --max-digits)\n"
            "  'analyze-words'  Word+digit strength & entropy audit (-w/--word-file required, --wordlist-dir)\n\n"
            "Examples:\n"
            "  typhoon generate -l 20 --exclude-ambiguous\n"
            "  typhoon generate-words -w /PATH -c 4 --min-digits 3 --max-digits 4\n"
            "  typhoon analyze-words -w /PATH --wordlist-dir /PATH\n"
            "  typhoon analyze 'P@ssword123' --wordlist-dir /PATH --recursive"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-h",
        "--help",
        action="help",
        default=argparse.SUPPRESS,
        help="Show this help message and exit",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        title="commands",
        metavar="<command>",
        help="Subcommand: 'generate', 'analyze', 'generate-words', or 'analyze-words'",
    )

    # 'Generate' subcommand
    gen_parser = subparsers.add_parser(
        "generate",
        add_help=False,
        parents=[common_parser],
        help="Generate a cryptographically secure random password",
        description=(
            "Generate a random password guaranteed to include uppercase letters,\n"
            "lowercase letters, digits, and symbols. Values below 8 are raised to 8,\n"
            "though 16+ characters is recommended for strong security."
        ),
        epilog=(
            "Examples:\n"
            "  typhoon generate\n"
            "  typhoon generate -l 24\n"
            "  typhoon generate --length 16 --exclude-ambiguous --no-banner"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    gen_parser.add_argument(
        "-h",
        "--help",
        action="help",
        default=argparse.SUPPRESS,
        help="Show help for the 'generate' subcommand and exit",
    )
    gen_parser.add_argument(
        "-l",
        "--length",
        type=int,
        default=16,
        metavar="N",
        help="Generate password of N character length (default: 16, minimum: 8; 16+ characters recommended)",
    )
    gen_parser.add_argument(
        "--exclude-ambiguous",
        action="store_true",
        help="Exclude visually ambiguous characters ('I', 'l', 'O', '0', '1', '|', '`') from the generated password",
    )

    # 'Analyze' subcommand
    an_parser = subparsers.add_parser(
        "analyze",
        add_help=False,
        parents=[common_parser],
        help="Evaluate a password's length, character classes, entropy, and patterns",
        description=(
            "Analyze a password locally for length, character class coverage,\n"
            "estimated pool entropy (bits), leetspeak/sequential patterns, wordlist matches,\n"
            "and overall rating. Omitting password uses a hidden getpass prompt (or --stdin).\n"
            "WARNING: Passing a password as a CLI argument can save it in shell history, \n"
            "which could lead to the password being compromised if viewed by another user \n"
            "or unauthorized person."
        ),
        epilog=(
            "Examples:\n"
            "  typhoon analyze\n"
            "  printf '%s' 'P@ssword123' | typhoon analyze --stdin\n"
            "  typhoon analyze 'P@ssword123' --wordlist-dir /PATH\n"
            "  typhoon analyze 'P@ssword123' --wordlist-dir /PATH --recursive"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    an_parser.add_argument(
        "-h",
        "--help",
        action="help",
        default=argparse.SUPPRESS,
        help="Show help for the 'analyze' subcommand and exit",
    )
    an_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read the password from standard input instead of prompting interactively",
    )
    an_parser.add_argument(
        "--wordlist-dir",
        type=str,
        default=None,
        metavar="PATH",
        help="Path to a wordlist file or directory of .txt/.gz wordlists to check",
    )
    an_parser.add_argument(
        "--recursive",
        action="store_true",
        help="Search subdirectories recursively when --wordlist-dir points to a directory",
    )
    an_parser.add_argument(
        "password",
        nargs="?",
        type=str,
        default=None,
        help="Optional password string to analyze (avoid the use of real secrets in this argument as they may be logged to shell history)",
    )

    # 'Generate-Words' subcommand
    gen_words_parser = subparsers.add_parser(
        "generate-words",
        add_help=False,
        parents=[common_parser],
        help="Generate a memorable word+digit password from a one-word-per-line file",
        description=(
            "Load a word file (one word per line), strip trailing 's and duplicates,\n"
            "and join N words (default: 4, minimum: 3) with digit separators (default: 3-4 digits).\n"
            "Digit separators allow leading zeros (e.g., word042word198word)."
        ),
        epilog=(
            "Examples:\n"
            "  typhoon generate-words -w /PATH\n"
            "  typhoon generate-words -w /PATH -c 5 --min-digits 3 --max-digits 4"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    gen_words_parser.add_argument(
        "-h",
        "--help",
        action="help",
        default=argparse.SUPPRESS,
        help="Show help for the 'generate-words' subcommand and exit",
    )
    gen_words_parser.add_argument(
        "-w",
        "--word-file",
        type=str,
        required=True,
        metavar="PATH",
        help="Path to input word file (one word per line)",
    )
    gen_words_parser.add_argument(
        "-c",
        "--words",
        type=int,
        default=4,
        metavar="COUNT",
        help="Number of words to combine (default: 4, minimum: 3)",
    )
    gen_words_parser.add_argument(
        "--min-digits",
        type=int,
        default=3,
        metavar="MIN",
        help="Minimum digits per separator block (default: 3)",
    )
    gen_words_parser.add_argument(
        "--max-digits",
        type=int,
        default=4,
        metavar="MAX",
        help="Maximum digits per separator block (default: 4)",
    )

    # 'Analyze-Words' subcommand
    an_words_parser = subparsers.add_parser(
        "analyze-words",
        add_help=False,
        parents=[common_parser],
        help="Analyze a word+digit format password's entropy and structure using a word file",
        description=(
            "Evaluate a word+digit format password using the cleaned word pool size from --word-file\n"
            "and digit separator lengths (with leading zeros allowed), plus optional weak/leaked\n"
            "wordlist checks (such as rockyou.txt).\n"
            "WARNING: Passing a password as a CLI argument may record it in shell history."
        ),
        epilog=(
            "Examples:\n"
            "  typhoon analyze-words -w /PATH\n"
            "  typhoon analyze-words -w /PATH --wordlist-dir /PATH\n"
            "  printf '%s' 'alpha123beta045gamma' | typhoon analyze-words -w /PATH --stdin"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    an_words_parser.add_argument(
        "-h",
        "--help",
        action="help",
        default=argparse.SUPPRESS,
        help="Show help for the 'analyze-words' subcommand and exit",
    )
    an_words_parser.add_argument(
        "-w",
        "--word-file",
        type=str,
        required=True,
        metavar="PATH",
        help="Path to the word file used to determine the cleaned word pool size",
    )
    an_words_parser.add_argument(
        "--stdin",
        action="store_true",
        help="Read the password from standard input instead of prompting interactively",
    )
    an_words_parser.add_argument(
        "--wordlist-dir",
        type=str,
        default=None,
        metavar="PATH",
        help="Path to a weak/leaked password file or directory (e.g., rockyou.txt) to check",
    )
    an_words_parser.add_argument(
        "--recursive",
        action="store_true",
        help="Search subdirectories recursively when --wordlist-dir points to a directory",
    )
    an_words_parser.add_argument(
        "password",
        nargs="?",
        type=str,
        default=None,
        help="Optional word+digit password string to analyze (avoid real secrets in CLI args)",
    )

    args = parser.parse_args()

    if not args.no_banner:
        print(CYAN + BANNER + RESET)

    if args.command == "generate":
        if args.length < 8:
            print(
                f"\n{YELLOW}Note: Requested length ({args.length}) is below minimum 8; adjusted to 8.{RESET}"
            )
        pwd = generate_random_password(
            length=args.length, exclude_ambiguous=args.exclude_ambiguous
        )
        ambig_status = (
            " | Excluding 'I', 'l', 'O', '0', '1', '|', '`'"
            if args.exclude_ambiguous
            else ""
        )
        print(f"\n[Length: {len(pwd)}{ambig_status}]")
        print(f"\nGenerated Password:\n  >>> {CYAN}{pwd}{RESET} <<<\n")

        # Run the analyzer on the new password so the user gets an immediate strength summary.
        analysis = analyze_password(pwd)
        rating_color = _rating_color(analysis["rating"])
        print(
            f"Strength Rating: {rating_color}{analysis['rating']}{RESET} "
            f"(Estimated Pool Entropy: {analysis['pool_entropy_bits']} bits)"
        )

    elif args.command == "analyze":
        target_password = _resolve_password_input(args)
        if target_password is None:
            sys.exit(1)

        print("\nAnalyzing password...")
        analysis = analyze_password(
            target_password,
            wordlist_dir=args.wordlist_dir,
            recursive=args.recursive,
        )

        print("\n--- Analysis Results ---")
        rating_color = _rating_color(analysis["rating"])
        print(f"Overall Rating: {rating_color}{analysis['rating']}{RESET}")
        print(
            f"Estimated Pool Entropy: {analysis['pool_entropy_bits']} bits "
            f"(Length: {analysis['length']} chars)"
        )
        print("\nDiagnostic Checks:")
        for check in analysis["checks"]:
            print_colored_check(check)

        if analysis["recommendations"]:
            print(f"\n{YELLOW}Recommendations for Improvement:{RESET}")
            for rec in analysis["recommendations"]:
                print(f"  - {rec}")
        print("-" * 26)

    elif args.command == "generate-words":
        if args.words < 3:
            print(
                f"\n{RED}Error: Word count (-c/--words) must be at least 3.{RESET}",
                file=sys.stderr,
            )
            sys.exit(1)
        if args.min_digits < 1 or args.max_digits < args.min_digits:
            print(
                f"\n{RED}Error: Ensure --min-digits >= 1 and --max-digits >= --min-digits.{RESET}",
                file=sys.stderr,
            )
            sys.exit(1)

        try:
            words = load_word_file(args.word_file)
            pwd = generate_word_password(
                words,
                word_count=args.words,
                min_digits=args.min_digits,
                max_digits=args.max_digits,
            )
        except (OSError, ValueError) as exc:
            print(f"\n{RED}Error: {exc}{RESET}", file=sys.stderr)
            sys.exit(1)

        print(f"\n[Words: {args.words} | Pool Size: {len(words)} | Digits: {args.min_digits}-{args.max_digits}]")
        print(f"\nGenerated Password:\n  >>> {CYAN}{pwd}{RESET} <<<\n")

        analysis = analyze_word_password(pwd, word_file=args.word_file)
        rating_color = _rating_color(analysis["rating"])
        print(
            f"Strength Rating: {rating_color}{analysis['rating']}{RESET} "
            f"(Estimated Entropy: {analysis['entropy_bits']} bits)"
        )

    elif args.command == "analyze-words":
        target_password = _resolve_password_input(args)
        if target_password is None:
            sys.exit(1)

        print("\nAnalyzing word password...")
        try:
            analysis = analyze_word_password(
                target_password,
                word_file=args.word_file,
                wordlist_dir=args.wordlist_dir,
                recursive=args.recursive,
            )
        except (OSError, ValueError) as exc:
            print(f"\n{RED}Error: {exc}{RESET}", file=sys.stderr)
            sys.exit(1)

        print("\n--- Word Analysis Results ---")
        rating_color = _rating_color(analysis["rating"])
        print(f"Overall Rating: {rating_color}{analysis['rating']}{RESET}")
        print(
            f"Estimated Entropy: {analysis['entropy_bits']} bits "
            f"(Words: {analysis['word_count']} | Pool Size: {analysis['pool_size']})"
        )
        print("\nDiagnostic Checks:")
        for check in analysis["checks"]:
            print_colored_check(check)

        if analysis["recommendations"]:
            print(f"\n{YELLOW}Recommendations for Improvement:{RESET}")
            for rec in analysis["recommendations"]:
                print(f"  - {rec}")
        print("-" * 29)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
