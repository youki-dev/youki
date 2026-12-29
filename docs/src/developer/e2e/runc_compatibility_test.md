# runc compatibility test

## Notes

This test verifies compatibility with runc by running runc’s
[integration tests](https://github.com/opencontainers/runc/tree/main/tests/integration)
against the youki binary.

The list of tests to run is defined in `tests/runc/runc_test_pattern`.
Each line is `<file>.bats: <test name>`, for example `run.bats: runc run`.
The test name is the string in `@test "..."` in that Bats file of runc.
An enabled line that does not match exactly one test fails the run.
Prefix a line with `[skip]` to skip that test. Only skipped lines can end with a comment (` # reason`).

After updating the runc submodule, regenerate the list from runc's Bats files:

```console
$ just update-runc-test-pattern
```

Tests are listed in Bats file name order, then in order of appearance.
Existing lines keep their `[skip]` prefix and comments.
New tests are added without `[skip]`, and tests removed from runc are dropped.
Both are reported, so run the new tests and add `[skip]` to the ones that fail.
A test that moved to another file counts as removed and new, so set its `[skip]` again.

## Local

```console
$ git submodule update --init --recursive
$ just test-runc-comp
```

## Results and report

Set `RUNC_TEST_RESULTS` to a directory to keep the result of each test.
The runner writes two files there: `pattern`, a copy of the pattern file,
and `results.tsv`, with `pass`, `fail` or `self-skip` (the test skipped itself) for each test it ran.
`runc_test_report.sh NEW [OLD]` prints a Markdown report of one such directory,
with the changes since an earlier one.

```console
$ RUNC_TEST_RESULTS=/tmp/runc-results just test-runc-comp
$ tests/runc/runc_test_report.sh /tmp/runc-results
```

The nightly run shows the report on its page, compared with the newest of the last 30 nightly runs that has complete results,
and uploads its own results as the artifact `runc-test-results`.
