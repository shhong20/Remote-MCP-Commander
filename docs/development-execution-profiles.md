# Explicit development execution profile declarations

This foundation validates operator declarations, not execution requests.
No remote endpoint or executable resolution is introduced in this stage.

The local Agent configuration field
`COMMANDER_DEVELOPMENT_EXECUTION_PROFILES_JSON` defaults to an empty object.
It is separate from development environment inventory; discovery never grants
execution authority. Only Personal-mode POSIX Agents parse declarations.
An operator must explicitly choose a prefix within an explicit allowed root,
a bounded profile ID, and a subset of the supported tool identities (python,
pytest). This parser accepts at most 16 profiles and 64 KiB of JSON; duplicate
keys, unexpected fields, traversal and unsupported tool names are rejected.
A pytest declaration also requires the existing Python permission. The
implicit Personal-mode home boundary is not used as an explicit root.

Validation is lexical only. A successful declaration is not proof that the
prefix exists, is trusted, or contains a working interpreter. No command
is launched, no PATH is altered, and no configuration is remotely mutated.

Before any execution route is added, a separate review must establish
operator-controlled registration, verified filesystem identity and executable
resolution, independent Gateway and Agent policy checks, exact tool identity
binding, existing cwd/environment and timeout restrictions, approval handling
where required, audit coverage, and fail-closed behavior on stale profiles.
Do not treat an inventory name, a caller-supplied path, a symlink escape,
or a failed execution request as a source of new execution permission.
Windows, sessions and PTY integration are outside this initial scope.
