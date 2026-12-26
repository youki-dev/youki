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
