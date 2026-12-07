# Contributing

Thanks for helping. Bug reports, false-positive / false-negative reports, new rules and new file formats are all welcome.

## Never share real data

Do **not** paste real secrets, real names, addresses or phone numbers into issues, pull requests or test files. Use obviously fake values. In tests, build secret-shaped strings at runtime (see `tests/helpers.py`) so that the repository itself stays clean and push protection is not triggered.

## Development

```sh
git clone https://github.com/Dempsey358/pubcheck
cd pubcheck
pip install -e ".[all]"
python -m unittest discover -s tests -v
pubcheck . --exclude tests     # the repository must scan clean
```

## Adding a rule

1. Add a `Rule` to `src/pubcheck/detectors.py` with a unique id, category, severity and English/Japanese descriptions.
2. Prefer patterns with a fixed prefix or a checksum; keep false positives low.
3. Add a positive and a negative test in `tests/test_pubcheck.py`.
4. Add the id to the rules table in `README.md`.

## Pull requests

Keep changes focused, add tests, and make sure CI passes. By contributing you agree that your work is released under the MIT License.
