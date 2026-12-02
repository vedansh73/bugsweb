# bugsweb

Authorized web reconnaissance, false-positive filtering, and structured reporting starter.

## Usage
1. Add authorized domain(s) to `scope.txt` or pass `--no-scope` for quick authorized checks.
2. Install dependency: `pip install requests`
3. Run: `python3 scanner.py example.com`

Generated reports are saved in `reports/`.
