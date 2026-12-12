# Checking pinned tools in continuous integration

The guard is `provared-mcp-executor`. A ruled tool is one that has a rule
in the settings' `tools`. With pinned tools, the guard hides a ruled tool
whose definition is not the one approved in the pins file, and refuses its
calls once it has seen it listed so (see "Pinned tools" in the guard's
README). The guard learns of a change only when the tools are listed.
This example runs the guard's `tools` command in continuous integration
(CI), so that a changed definition fails a job even when no agent has
listed the tools.

`tool-check.yml` is a GitHub Actions workflow. Every day, on each pull
request, and when started by hand, it runs:

```sh
provared-mcp-executor tools --config <settings file>
```

GitHub may delay or drop a scheduled run, and turns the schedule off in a
public repository after 60 days with no activity. Check that it still
runs.

It runs the command without `--approve`, so the command writes neither
the pins file nor the seen file (the file beside the pins file where the
guard keeps a definition it hid from an agent). It approves nothing.

It has not been run in GitHub Actions. Its YAML was checked to parse, and
each statement here was checked against the code of
`provared-mcp-executor` 0.7.0.

## What it checks

- The command reaches the tool server as the executor would: it starts the
  program the settings name, with its environment, or it asks the HTTP
  upstream with `upstream.credential`. It reads the server's `tools/list`,
  every page, up to 1,000.
- For each tool that has a rule in `tools`, it compares the whole
  definition the server listed with the one in the pins file. It prints
  `same`, `changed`, `new` (no approved definition) or `missing` (not
  listed), with both fingerprints, and, for a changed tool, each member
  that differs.
- It ends with 0 where every ruled tool is `same` and listed once. It ends
  with 1 where any ruled tool is `changed`, `new` or `missing`, or is
  listed twice in one page (or beside a name that differs only in
  capitals), or on more than one page. A missing pins file counts as one
  with no approved definition, so every ruled tool is `new`. The job then
  fails.
- From the guard's 0.8.0, the command also
  compares the server's `instructions`, its own title and description,
  and its prompts, resources and resource templates with the pins file,
  and ends with 0 only where each of them is `same` too (`missing`, for
  one approved and no longer given, does not count). A pins file made
  with 0.7.0 approves none of them, so the job fails with 0.8.0 until
  they are approved. A list the server does not answer (method not
  found) is taken as listing nothing.
- It ends with 2 where it could not run: the settings have problems or
  name no pins file, the pins file has problems, the credential cannot be
  read or is refused, or the tool server cannot be reached, answers with
  an error, or gives more than 1,000 pages. The job fails then too. (It
  also ends with 1, before it reads anything, where the guard's own
  library cannot be loaded; it says so.)
- It compares with the pins file in the job's checkout. On a pull
  request, that is the pins file and the settings as they would be with
  the pull request merged.

## What it does not check

- With the guard at 0.7.0, only the definitions of ruled tools: not
  resources, not prompts, not the `instructions` in the server's answer
  to `initialize` (0.8.0 checks those, as above). With either version,
  not tools that have no rule in `tools`, and not what the tool server
  does when a tool is called or a prompt or resource is fetched.
- Only what the server lists to the command's own session. A server may
  list a tool differently to different clients. The guard's README tells
  of a server that listed a tool to the agent with an `outputSchema` it
  left out for the command: the command said `same` while the agent's
  list hid the tool. Use `tools --seen` on the guard's computer for that.
- Only at the time it runs. A change made after a run is not seen until
  the next run. Between runs, the guard itself still hides and refuses a
  changed tool, once it sees it listed.
- Not the guard that is running. A pins file changed in the repository
  is not in force until it is put in place where the running guard reads
  it. From 0.9.0 the guard then uses it from its next list or call, with
  no restart; 0.8.0 and earlier read it at start only, so there the guard
  must be started again.

## Set it up

1. Keep the guard's settings and its pins file in the repository. The
   check needs a settings file that the command can read in the job: the
   settings the guard uses, or a copy of them for the check with the same
   `tools`, `pins` and tool server. The copy must still be complete
   settings, and needs at least one ruled tool: with none, the check
   passes having checked nothing. A path in the settings is read from the
   settings file's folder.
2. Name the credential file in the settings with a path the job can write,
   such as `"upstream": {"url": "…", "credential": {"file":
   "secrets/upstream-token"}}`, and keep that path out of the repository
   (in `.gitignore`).
3. Add the tool server's credential as a repository secret named
   `GUARD_UPSTREAM_TOKEN` (Settings, Secrets and variables, Actions). The
   workflow puts it in the environment of one step, which writes it to the
   credential file, readable by its owner only, with no line ending added.
   The last step takes the file away, whether the check passed or not.
4. Copy `tool-check.yml` into `.github/workflows/`, and set
   `GUARD_SETTINGS` and `GUARD_CREDENTIAL_FILE` to your paths.

The workflow pins each action by its full commit, Node.js at 24.22.1, and
the guard at 0.7.0. The guard's package names its library at an exact
version. Change these on purpose, not by chance.

Where the tool server is a program the guard starts, the job must install
that program, and the settings' `server.env` must find its credential in
the job: a file the job writes from a secret, as above.

## The credential, and the risk of giving it to CI

The check needs the tool server's credential in the CI job. Whoever can
read it there can use the tool server as the guard does, without the
guard. So:

- Use a credential that can only read, where the tool server offers one.
  The check only lists tools: it calls none.
- GitHub Actions does not give secrets to a pull request from a fork,
  unless a private repository's setting "Send secrets to workflows from
  pull requests" is on. Leave it off. Without the secret the check fails.
  A pull request from Dependabot is treated the same way. Do not work
  round this with `pull_request_target` and a checkout of the pull
  request's head: the fork's settings would then run with the credential.
- Whoever can push a branch to the repository can change the settings or
  the workflow on it, and so send the credential to another address. Give
  push access, and the secret, to those you would trust with the
  credential itself.

## With `upstream.oauth`

Where the settings name `upstream.oauth`, each agent reaches the upstream
with its own tokens. Then the command:

- needs `--agent <name>`, and lists the tools through that agent's
  connection;
- needs that agent's tokens: the tokens file and the key it is read with;
- takes the state file's lock (`oauth.state`) first, so it is refused
  while an executor with that state file runs on the same computer (on
  Linux, two containers that share a folder but not a network do not see
  each other's lock);
- renews the agent's tokens where they are due, or after a refusal (HTTP
  401), as the executor does, and writes the renewed ones to the tokens
  file in the job.

A copy of the tokens file in CI is a second holder of the agent's tokens,
and its renewals do not reach the guard's own file. So, for CI, use a
fixed credential with `upstream.credential`, read-only where the server
allows it, rather than an agent's OAuth tokens. The workflow here is for
a fixed credential.
