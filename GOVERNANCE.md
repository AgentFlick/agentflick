# Governance

How decisions are made in AgentFlick today, and how other people get a say in them.

## Today

AgentFlick has one maintainer, who can merge, release and decide alone:

| Maintainer | Role |
|---|---|
| [@KayraYavuz](https://github.com/KayraYavuz) | Lead maintainer |

There is no second person who could take over. That is a known risk, and finding more maintainers, preferably from other organizations,
is a goal of the project. The rules below say how that happens.

## Roles

- **Contributor:** anyone who opens an issue or a pull request. No agreement to sign; see [CONTRIBUTING.md](CONTRIBUTING.md).
- **Maintainer:** can merge pull requests, publish releases and handle security reports. Maintainers act for the project, not for
  their employer. A seat belongs to the person and does not pass to a colleague.
- **Lead maintainer:** a maintainer who also breaks ties.

## Decisions

- Ordinary changes are decided in the pull request. Large changes start with an issue, so that people can object before the work is done.
- With one maintainer, that maintainer decides and writes the reason in the issue or pull request.
- With two or more, a change needs the approval of a maintainer who did not write it. Typing and formatting fixes do not.
- If maintainers disagree, they vote: a simple majority decides, and the lead maintainer breaks a tie.

These changes always start with a public issue that stays open for at least seven days, because users depend on them:

- what the gate or the sensor allows by default;
- a breaking change to the event schema ([docs/event-schema.md](docs/event-schema.md)), the zone file or the configuration;
- the license or this document.

A fix for a vulnerability that is not public yet is the exception: it follows [SECURITY.md](SECURITY.md) and is explained after the release.

## Becoming a maintainer

Someone can be proposed, by themselves or by others, in a public issue once they have:

- several merged pull requests over at least two months, at least one of them more than a small fix;
- shown care for the project's two habits: a behaviour change comes with a test, and limits are written down plainly.

The current maintainers decide by majority within two weeks and give their reasons in the issue. Money or employment does not count.

## Leaving

A maintainer can step down at any time. One who has been inactive for six months moves to a list of former maintainers and loses merge
rights; asking is enough to come back within a year. A maintainer who abuses their access can be removed by a majority of the others.

## Releases

Any maintainer can release. The version is tagged `vX.Y.Z`; the tag starts the [release workflow](.github/workflows/release.yml), which
publishes the gateway image and the Helm chart. CI must be green on the commit that is tagged.

## Changing this document

By pull request, after the seven-day issue described above, with a majority of the maintainers.
