# Reporting a fault in the security of Provared

**Provared ended on 20 December 2026. No further versions or security
fixes are planned.** Use the latest published version, and read the
[security advisories](https://github.com/provared/provared/security/advisories).

Provared is a format for signed records and a checker that reads them.
A fault that lets a changed record read as intact, lets a record read as
within its permission when it is not, lets a signature or a time-stamp
be forged, or lets the stub writer take an action after the person's
cancellation reached it, is a security fault.

A fault can still be reported privately on GitHub, through the
repository's Security tab
(https://github.com/provared/provared/security/advisories/new), or by
email to hello@prova.red with the subject "Security". Reports are read,
but there is no set time for an answer and no fixed version is planned.
Please write privately before opening a public issue about such a fault.

Every published version stays on npm and the Python Package Index, so
that a record made with one version can always be checked by that
version.

What the record does not protect against is set out in
`docs/threat-model.md`. An agent that acts and writes no stub leaves no
trace, and a one-sided stub is one side's word: those are stated limits
of the format, not faults.
