# Security policy

## Reporting a vulnerability

Please report it privately through GitHub:
**[Report a vulnerability](https://github.com/sumeetkumar10/vuln-scanner-api/security/advisories/new)**.
Don't open a public issue or pull request for it.

Please include:

- the version or image digest, and how you run it (Compose, or your own setup)
- the steps to reproduce it, with the smallest manifest or request that shows it
- what an attacker gains

Replace real credentials and private package names with made-up ones.

## What to expect

One person maintains this project, so these times are best effort:

- a first reply within 7 days
- an assessment within 21 days: whether it is accepted, and what happens next

There is no promised date for a fix. We agree on when to publish the details, and you are credited if
you want to be.

## Supported versions

Only the [latest release](https://github.com/sumeetkumar10/vuln-scanner-api/releases) gets fixes, as a
new version.

| Version | Supported |
|---|---|
| Latest release, 1.0.0 or newer | Yes |
| Older releases | No, please upgrade |
| Release candidates (`1.0.0rc1`, `1.0.0rc2`) | No, please upgrade |

## Scope

In scope, for example:

- a vulnerable package that a report shows as clean, or leaves out, without a warning
- credentials from an upload that are stored, returned or logged
- denial of service by one request or a few small ones
- a way around the signing or tagging of release images

Out of scope:

- a risk that is already documented in the [threat model](docs/THREAT_MODEL.md) or the
  [README](README.md), **if the report shows nothing worse than what is documented**
- denial of service that needs a high volume of traffic
- wrong or missing data in an advisory itself: report that to [OSV.dev](https://osv.dev) or the database
  that published it
- problems that exist only because a setting was changed to a less safe value
- output of a scanning tool without a working example
