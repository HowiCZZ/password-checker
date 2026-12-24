# Password Strength & Breach Checker

A Python CLI tool that estimates password entropy, gives strength feedback, and checks whether a password appears in known breaches using the Pwned Passwords k-anonymity API (only the first 5 SHA-1 characters are sent).

## How to run

~~~bash
python password_check.py
~~~

## Example

~~~text
Enter password to check (hidden):
Strength: WEAK (36.5 bits of entropy)
  - Use at least 12 characters.
  - Add uppercase letters.
  - Add symbols (e.g. !@#$%).
Breach check: FOUND in 4,123,456 known breaches — do NOT use this.
~~~

## Notes

- Uses only the Python standard library (`getpass`, `hashlib`, `math`, `re`, `urllib.request`).
- Your full password is never transmitted over the network.
