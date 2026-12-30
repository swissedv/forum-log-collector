# Code signing policy

**Status:** This project intends to apply to SignPath Foundation. Until the application is approved, releases are **not signed**.

<!-- After approval: delete the status line above and activate the next line by removing the comment marks.
Free code signing provided by [SignPath.io](https://signpath.io/), certificate by [SignPath Foundation](https://signpath.org/).
-->

## Team roles

- Authors, reviewers and approvers: [YOUR-GITHUB-NAME](https://github.com/YOUR-GITHUB-NAME)

Changes from other contributors are reviewed before they are merged. Every signing request is approved manually.

## Builds

Release files are built by GitHub Actions from the tagged source code in this repository, see
[release.yml](.github/workflows/release.yml). Only this project's own executable is signed. Third-party tools are not included.

## Privacy

This program will not transfer any information to other networked systems unless specifically requested by the user
or the person installing or operating it.
