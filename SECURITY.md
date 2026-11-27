# Security policy

## Reporting a vulnerability

Please do not open a public issue for a vulnerability report. Use a private GitHub Security Advisory for this repository.

Include:

- the exact input or API call
- the expected classification or policy result
- the actual result
- the Node.js version and operating system
- whether the issue depends on IPv4 parser differentials, IPv6 transition tunneling, CIDR matching, or forwarded-header trust logic

## Scope

In scope:

- parser acceptance differences that let ambiguous IPv4 or IPv6 input bypass validation
- incorrect extraction of embedded IPv4 addresses from transition mechanisms
- incorrect special-purpose, cloud metadata, loopback, private, link-local, or CGNAT classification
- deny rules that can be bypassed through IPv4-mapped or transition encodings
- trust confusion in `Forwarded` or `X-Forwarded-For` extraction
- injection or terminal-control output through the CLI

Out of scope:

- DNS resolution behavior, because this library is offline by design
- URL parsing, redirect following, or application framework behavior
- attacks that require the caller to mark an untrusted proxy or metadata address as trusted
- use of explicit compatibility options exactly as documented

## Supported versions

Only the latest release line receives security fixes.
