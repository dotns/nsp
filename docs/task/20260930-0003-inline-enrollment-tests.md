# Inline enrollment regression tests

- **status**: in_progress
- **priority**: P1
- **createdAt**: 2026-09-30 00:03 UTC

## Investigation

The control and descriptor test modules include separate source files containing
one regression test each. The tests already exercise the required behavior;
only their placement needs to change.

## Proposal

Move each test into its containing test module without changing its name,
statements, or assertions. Remove the include directives and the two source
files. Preserve all production code and unrelated tests.

## Acceptance

- The descriptor DNS secondary reservation test passes.
- The validated control path test passes.
- Neither separate source file remains tracked, and no test include remains.
- The moved test bodies match the originals after removing module indentation.

## Verification

Before editing, the structural check failed because both separate source files
were tracked and both test modules still contained include directives.
The structural acceptance check passes after moving the tests. Both test bodies
match their original source exactly except for module indentation. The scoped
`rustfmt --check --edition 2021` check and staged whitespace check pass.

Both focused tests were started with `cargo test -p nsp --bin nsp`, using the
existing test names as filters. Compilation is still in progress; passing test
results have not yet been established.

An initial formatting check explicitly selected edition 2024 and reported
formatting differences in unchanged code. Selecting edition 2021 passes without
source changes. No workspace-wide checks were run.
