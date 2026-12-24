import getpass
import hashlib
import math
import re
import urllib.request


def estimate_entropy(password: str) -> float:
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"\d", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 32
    if pool == 0 or not password:
        return 0.0
    return len(password) * math.log2(pool)


def rate_strength(password: str) -> tuple[str, list[str], float]:
    tips: list[str] = []
    if len(password) < 12:
        tips.append("Use at least 12 characters.")
    if not re.search(r"[a-z]", password):
        tips.append("Add lowercase letters.")
    if not re.search(r"[A-Z]", password):
        tips.append("Add uppercase letters.")
    if not re.search(r"\d", password):
        tips.append("Add digits.")
    if not re.search(r"[^a-zA-Z0-9]", password):
        tips.append("Add symbols (e.g. !@#$%).")

    entropy = estimate_entropy(password)
    if entropy < 40:
        label = "WEAK"
    elif entropy < 60:
        label = "MODERATE"
    elif entropy < 80:
        label = "STRONG"
    else:
        label = "VERY STRONG"
    return label, tips, entropy


def check_breach_count(password: str) -> int:
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]
    url = f"https://api.pwnedpasswords.com/range/{prefix}"
    req = urllib.request.Request(url, headers={"User-Agent": "HowiCZZ-PasswordChecker/1.0"})
    with urllib.request.urlopen(req, timeout=10) as resp:
        for line in resp.read().decode("utf-8").splitlines():
            h, count = line.split(":")
            if h == suffix:
                return int(count)
    return 0


def main() -> None:
    password = getpass.getpass("Enter password to check (hidden): ")
    if not password:
        print("Empty password.")
        return

    label, tips, entropy = rate_strength(password)
    print(f"\nStrength: {label} ({entropy:.1f} bits of entropy)")
    for tip in tips:
        print(f"  - {tip}")

    try:
        count = check_breach_count(password)
        if count:
            print(f"Breach check: FOUND in {count:,} known breaches — do NOT use this.")
        else:
            print("Breach check: Not found in known breaches.")
    except Exception as exc:
        print(f"Breach check failed (network error): {exc}")


if __name__ == "__main__":
    main()
