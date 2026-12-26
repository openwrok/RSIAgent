A job status read that no longer refuses a job that moved (plan2:A0A-21)

Runs on commit 9f0f9db5b0797298876a3e554b6cc10e4c44e373 (base 620eb81), debug
build, 4 cores. Tests, smoke, polling, MCP and Python scripts ran as uid 65534
in a private mount namespace; fmt, check, clippy, gates and doctests as root.

Whole workspace suite, 240 test programs, in two parts
  tests-nonroot-part1.txt   171 programs finished, all exit 0, 2420 tests passed.
                            Cut off in the 172nd by a restart.
  tests-nonroot-part2.txt   The 172nd to the last, 69 programs: 68 exit 0 and one
                            exit 101, evo-storage's own tests, 45 passed and 1
                            failed. The "exit 0" at the end of the file is the
                            wrapper's, which did not pass the code on: it is not
                            a pass. A few tests start their own test process, so
                            the file has more result lines than programs.
  Together: 3058 tests passed, 1 failed.

The failed test
  owned_config_workspace::tests::symlink_hardlink_special_objects_are_refused.
  The cause is the local runner: it puts TMPDIR on a tmpfs while the workspace
  is created on disk, and the test makes a hard link between the two: "Invalid
  cross-device link" (os error 18).
  evo-storage-one-device.txt   the same test program with both on one device:
                               46 passed, 0 failed. The file holds the test
                               output only, not the command.
  A0A-21 does not touch evo-storage. CI ran on a different runner and passed.

Other checks
  fmt.txt, check.txt, clippy.txt   as in CI
  gates.txt                  build inputs, dependency register, ledger drift,
                             workspace smoke, V123, support scope, statistics
  doctests.txt               the workspace has no doctests (0 run)
  smoke-20.txt               scripts/smoke_cli.py, 25 runs in a row, all passed
  poll-400.txt               400 replay.run jobs polled by CLI every 20 ms, with
                             the change: 800 polls, no 409
  poll-400-base.txt          the same with dispatch.rs of 620eb81: 14 of 800
                             polls answered 409, in 14 of 400 jobs
  mcp-stdio.txt              50 passed
  python-tests.txt           580 run, OK, 50 skipped
  final-state.txt            the tree after all runs: the commit, no changes

The new tests
  tests-on-unchanged-code.txt   all four fail on dispatch.rs of 620eb81 (run
                                before the commit was made)
  red-unchanged.txt             the same again on the final commit
  mutations.txt                 eight single edits of the new code, each turns
                                at least one of the four red; none without edit
  repeated-submission-200.txt   the repeated-submission test 200 times: always
                                red unchanged, always green changed (run before
                                the commit message was amended; same tree)
  seed-catalog-cause.txt        an earlier non-root attempt failed one test that
                                calls git: git refuses a tree owned by another
                                user. The runners set safe.directory for it.

Scripts (paths are those of the machine that ran them)
  nonroot.py.txt       runs every workspace test program as uid 65534
  asnobody.py.txt      runs one command the same way
  mutate.py.txt        the eight edits
  race_driver.py.txt   the polling measurement

Not tested: a release build, real model latency, a large database, and
cancelling or repeating a running optimization.step.
