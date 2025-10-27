import sys
import getpass
import re
from zxcvbn import zxcvbn
from collections import Counter

# -----------------------------
# Minimum Password Requirements
# -----------------------------
MIN_LENGTH = 8
REQUIRE_UPPER = True
REQUIRE_LOWER = True
REQUIRE_DIGIT = True
REQUIRE_SYMBOL = False  # Set True if special symbols are required

# -----------------------------
# Function: validate_password
# -----------------------------
def validate_password(password: str):
    """
    Check if the password meets minimum requirements.
    Returns a list of errors if requirements are not met.
    """
    errors = []

    if len(password) < MIN_LENGTH:
        errors.append(f"Password must be at least {MIN_LENGTH} characters long.")
    if REQUIRE_UPPER and not re.search(r"[A-Z]", password):
        errors.append("Password must include at least one uppercase letter.")
    if REQUIRE_LOWER and not re.search(r"[a-z]", password):
        errors.append("Password must include at least one lowercase letter.")
    if REQUIRE_DIGIT and not re.search(r"[0-9]", password):
        errors.append("Password must include at least one digit.")
    if REQUIRE_SYMBOL and not re.search(r"[!@#$%^&*()_+\-=\[\]{};':\"\\|,.<>\/?]", password):
        errors.append("Password must include at least one special symbol.")
   
    return errors

# -----------------------------
# Function: analyze_password
# -----------------------------
def analyze_password(password: str):
    """
    Analyze a password using minimum requirement checks and zxcvbn.
    Returns a dictionary with validation results, score, feedback, and crack time.
    """
    # First, validate minimum requirements
    errors = validate_password(password)
    if errors:
        return {
            "password": password,
            "valid": False,
            "errors": errors,
            "score": None,
            "feedback": None,
            "crack_time": None
        }

    # Use zxcvbn to estimate password strength
    result = zxcvbn(password)
    feedback = result['feedback']
    crack_time = result['crack_times_display']['offline_slow_hashing_1e4_per_second']

    return {
        "password": password,
        "valid": True,
        "score": result['score'],
        "feedback": feedback,
        "crack_time": crack_time
    }

# -----------------------------
# Function: test_single_password
# -----------------------------
def test_single_password():
    """
    Prompt the user to enter a password securely and analyze it.
    Displays score, crack time, and suggestions.
    """
    password = getpass.getpass("[?] Enter your password: ")
    result = analyze_password(password)

    print("\n--- Password Analysis ---")
    print(f"Password: {password}")

    if not result["valid"]:
        print("⚠️  Password does NOT meet minimum requirements:")
        for e in result["errors"]:
            print("  -", e)
        return

    # Display results for valid password
    print(f"Score: {result['score']}/4")
    print(f"Crack Time (slow hashing): {result['crack_time']}")
   
    if result["feedback"].get("warning"):
        print("⚠️ Warning:", result["feedback"]["warning"])
    if result["feedback"].get("suggestions"):
        print("💡 Suggestions:")
        for suggestion in result["feedback"]["suggestions"]:
            print("  -", suggestion)

# -----------------------------
# Function: test_multiple_passwords
# -----------------------------
def test_multiple_passwords(filename: str):
    """
    Analyze multiple passwords from a file.
    Prints individual results and a summary report.
    """
    try:
        # Read passwords from file
        with open(filename, "r") as file:
            passwords = [line.strip() for line in file if line.strip()]
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        return

    all_results = []
    for password in passwords:
        result = analyze_password(password)
        all_results.append(result)

    print("\n--- Password Analysis Report ---")
    scores = []
    suggestion_counter = Counter()

    # Display results for each password
    for r in all_results:
        print(f"\nPassword: {r['password']}")
        if not r["valid"]:
            print("⚠️  FAILED minimum requirements:")
            for e in r["errors"]:
                print("  -", e)
            continue

        print(f"Score: {r['score']}/4")
        print(f"Crack Time: {r['crack_time']}")
        scores.append(r['score'])

        if r["feedback"].get("warning"):
            print("⚠️ Warning:", r["feedback"]["warning"])
            suggestion_counter[r["feedback"]["warning"]] += 1
        if r["feedback"].get("suggestions"):
            print("💡 Suggestions:")
            for s in r["feedback"]["suggestions"]:
                print("  -", s)
                suggestion_counter[s] += 1

    # Summary report for batch analysis
    if scores:
        avg_score = sum(scores) / len(scores)
        print(f"\n=== Summary Report ===")
        print(f"Total passwords analyzed: {len(passwords)}")
        print(f"Passwords passing minimum requirements: {len(scores)}")
        print(f"Average password strength score: {avg_score:.2f}/4")
        print("\nMost common improvement suggestions:")
        for suggestion, count in suggestion_counter.most_common(5):
            print(f"  - {suggestion} (appeared {count} times)")

# -----------------------------
# Main Program
# -----------------------------
if __name__ == "__main__":
    if len(sys.argv) == 2:
        # Analyze passwords from a file
        test_multiple_passwords(sys.argv[1])
    elif len(sys.argv) == 1:
        # Analyze a single password
        test_single_password()
    else:
        print(
            "Usage:\n"
            "  python password_audit.py <file>   # Analyze passwords from a file\n"
            "  python password_audit.py          # Analyze a single password"
        )
