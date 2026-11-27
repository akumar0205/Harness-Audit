# Contributing to Harness Audit

Use Python 3.11 or later. Run the test suite with `python3 -m unittest discover -s tests -v` and exercise the synthetic scan before submitting a change. For PostgreSQL integration tests, set `HARNESS_TEST_POSTGRES` to a disposable test database and install `deploy/requirements.txt`.

Use synthetic fixtures for new rules. Cover the triggering setting, a typical safe setting, and omission of secrets from output. Update the scan coverage documentation when adding a discovery path. [Vendor references](README.md#vendor-references)

Use pull requests for changes. See [SECURITY.md](SECURITY.md) for vulnerability reports.
