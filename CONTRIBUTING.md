# Contributing to Securenet

Bug reports, feature ideas, documentation fixes, and code changes are welcome. Open a GitHub issue to report a problem or discuss a larger change.

For a bug report, include your Linux distribution, the Securenet mode and command you ran, steps to reproduce the problem, and the expected and actual behavior. Share only the relevant output and redact keys, VPN endpoints, hostnames, and other private network details.

To propose a change, fork the repository, make the change on a branch, and open a pull request. Describe what changed and how you tested it. Link any related issue and update the README or example configuration if the change affects setup or commands.

Run the test suite from the repository root before opening a pull request.

```sh
python3 -m unittest discover -s tests -v
```

The firewall test needs Linux networking tools and user and network namespace support. The test skips when those requirements are unavailable. See [Verification](README.md#verification) for checks that run on an installed client.
