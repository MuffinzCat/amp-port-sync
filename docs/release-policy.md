# Release policy

## Tag gate

A tag may be proposed only from clean, synchronised `main`. The target commit
must pass compilation, tests, static safety checks, secret checks and package
inspection. The checkpoint must be user-installable and logically coherent.

Prereleases are appropriate for prototypes, incomplete compatibility or
acceptance-testing milestones. Stable releases require the documented supported
behaviour to be complete and privately acceptance-tested.

## Versions

- Patch: backwards-compatible fixes
- Minor: backwards-compatible features
- Major: incompatible changes

Supported tags are `vMAJOR.MINOR.PATCH` and
`vMAJOR.MINOR.PATCH-alpha.N`, `-beta.N`, or `-rc.N`.

Never release credentials, acceptance logs, machine inventory or local private
configuration. Release notes must describe project changes only.
